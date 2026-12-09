use std::path::PathBuf;

use async_trait::async_trait;
use mysql_async::{Conn, Error, IoError, Opts, OptsBuilder, SslOpts, prelude::Queryable as _};
use tokio::task::JoinHandle;

use super::{
    Driver, TIMEOUTS, account_error,
    failure::{Failure, Phase, Role, bounded, io_kind_name},
    settings::{Target, Tls},
    tls,
};
use crate::{error::SafeDetail, integrations::IntegrationError};

/// The host part of an account written without one, which MySQL itself reads as "any host".
const ANY_HOST: &str = "%";

/// Statements below write the password as a string literal with backslashes escaped. A session in
/// `NO_BACKSLASH_ESCAPES` mode would read that escaping literally and store a different password,
/// so the admin session drops the mode first.
const CLEAR_BACKSLASH_MODE: &str =
    "SET SESSION sql_mode = REPLACE(@@SESSION.sql_mode, 'NO_BACKSLASH_ESCAPES', '')";

/// In gbk, big5, sjis and cp932 a backslash can be the second byte of a character, so a client
/// charset that is one of them lets a password swallow the backslash that escapes its quote and
/// end the literal early. The server can force such a charset on the session (`init_connect`, or
/// ignoring the client's handshake), so the admin session pins one in which every byte below 0x80
/// stands alone.
const PIN_CHARSET: &str = "SET NAMES utf8mb4";

/// Makes the server give up on the password statement before the client gives up on it, so the
/// statement can't stay queued and land later. MySQL bounds the wait for a lock, including a
/// global read lock, with `lock_wait_timeout`; `max_execution_time` would not help, as it covers
/// `SELECT` only. MariaDB waits for its backup lock regardless of `lock_wait_timeout`, so it also
/// gets `max_statement_time`, inside a `/*M! */` comment that only MariaDB executes.
fn statement_limits_sql() -> String {
    let secs = TIMEOUTS.server_statement.as_secs();
    format!("SET SESSION lock_wait_timeout = {secs} /*M! , max_statement_time = {secs} */")
}

/// `ER_NO_SUCH_THREAD`: the session ended before it was killed, which is the goal.
const ER_NO_SUCH_THREAD: u16 = 1094;

/// Rotates MySQL and MariaDB accounts with `ALTER USER ... IDENTIFIED BY`.
#[derive(Debug, Default)]
pub(super) struct MySqlDriver;

impl MySqlDriver {
    fn options(
        target: &Target<'_>,
        user: &str,
        password: &str,
        as_admin: bool,
    ) -> Result<Opts, Failure> {
        let ssl = match target.tls {
            Tls::Required { ca_certificate } => {
                let mut ssl = SslOpts::default();
                if let Some(path) = ca_certificate {
                    // Check the file here so a bad one reports the same fixed kinds as elsewhere.
                    tls::read_anchors(path)?;
                    ssl = ssl.with_root_certs(vec![PathBuf::from(path).into()]);
                }
                Some(ssl)
            }
            Tls::Disabled => None,
        };
        let mut builder = OptsBuilder::default()
            .ip_or_hostname(target.host)
            .tcp_port(target.port)
            .user(Some(user))
            .pass(Some(password))
            .db_name(target.database)
            .ssl_opts(ssl)
            .prefer_socket(false);
        if as_admin {
            builder = builder.init(vec![
                PIN_CHARSET.to_owned(),
                CLEAR_BACKSLASH_MODE.to_owned(),
                statement_limits_sql(),
            ]);
        }
        Ok(builder.into())
    }

    pub(super) async fn connect(
        target: &Target<'_>,
        user: &str,
        password: &str,
        as_admin: bool,
    ) -> Result<Conn, Failure> {
        let opts = Self::options(target, user, password, as_admin)?;
        bounded(TIMEOUTS.connect, async {
            // The client library panics, instead of failing, on a few server answers it can't
            // handle: an ed25519 or parsec login without the matching feature, a password too
            // long for the RSA exchange of a plaintext `caching_sha2_password` login, a malformed
            // public key. A separate task turns such a panic into an error, so it can't unwind
            // through the connector.
            let mut task = AbortOnDrop(tokio::spawn(async move { Conn::new(opts).await }));
            match (&mut task.0).await {
                Ok(connected) => connected.map_err(|e| mysql_failure(&e)),
                Err(e) if e.is_panic() => Err(Failure::Other(SafeDetail::from_kind("ClientPanic"))),
                Err(_) => Err(Failure::Other(SafeDetail::from_kind("ClientError"))),
            }
        })
        .await
    }
}

/// Stops the task when the wait for it is dropped, such as on a timeout.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[async_trait]
impl Driver for MySqlDriver {
    async fn reset_password(
        &self,
        target: &Target<'_>,
        identity: &str,
        new_password: &str,
    ) -> Result<(), IntegrationError> {
        let account = Account::parse(identity, target)?;
        if new_password.contains('\0') {
            return Err(account_error("PasswordNotEncodable"));
        }
        let mut conn = Self::connect(target, target.admin_user, target.admin_password, true)
            .await
            .map_err(|f| f.into_error(Phase::BeforeWrite, Role::Admin))?;
        // Nothing is written while the server and the account are inspected, so a failure here
        // leaves the target unchanged.
        let planned = bounded(TIMEOUTS.operation, async {
            plan(&mut conn, &account, new_password, target.tls).await
        })
        .await;
        let statements = match planned {
            Ok(statements) => statements,
            Err(f) => {
                close(conn).await;
                return Err(f.into_error(Phase::BeforeWrite, Role::Admin));
            }
        };
        let written = bounded(TIMEOUTS.operation, async {
            for statement in &statements {
                conn.query_drop(statement)
                    .await
                    .map_err(|e| mysql_failure(&e))?;
            }
            Ok(())
        })
        .await;
        // Best effort: the write's answer is already in hand.
        close(conn).await;
        written.map_err(|f| f.into_error(Phase::Write, Role::Admin))
    }

    async fn verify_login(
        &self,
        target: &Target<'_>,
        identity: &str,
        new_password: &str,
    ) -> Result<(), IntegrationError> {
        // Authenticate by user name alone; the server picks the account matching this client's
        // host, which is the one that must hold the new password.
        let account = Account::parse(identity, target)?;
        // The database privilege check comes after authentication, so an account that may not open
        // the configured database has still proven the password.
        match Self::connect(target, account.user, new_password, false).await {
            Ok(conn) => close(conn).await,
            Err(Failure::PermissionDenied) => {}
            Err(f) => return Err(f.into_error(Phase::AfterWrite, Role::Rotated)),
        }
        Ok(())
    }

    async fn terminate_sessions(
        &self,
        target: &Target<'_>,
        identity: &str,
    ) -> Result<(), IntegrationError> {
        let account = Account::parse(identity, target)?;
        let as_error = |f: Failure| f.into_error(Phase::AfterWrite, Role::Admin);
        let mut conn = Self::connect(target, target.admin_user, target.admin_password, true)
            .await
            .map_err(as_error)?;
        let killed = bounded(TIMEOUTS.operation, async {
            let ids: Vec<u64> = conn
                .exec(LIST_SESSIONS_SQL, (account.user,))
                .await
                .map_err(|e| mysql_failure(&e))?;
            for id in ids {
                // `id` is a number read back from the server, so formatting it is safe.
                match conn.query_drop(format!("KILL CONNECTION {id}")).await {
                    Err(Error::Server(e)) if e.code == ER_NO_SUCH_THREAD => {}
                    other => other.map_err(|e| mysql_failure(&e))?,
                }
            }
            Ok(())
        })
        .await;
        close(conn).await;
        killed.map_err(as_error)
    }
}

/// Best effort, and bounded because a peer that stopped reading can stall the close handshake.
async fn close(conn: Conn) {
    drop(tokio::time::timeout(TIMEOUTS.close, conn.disconnect()).await);
}

/// The user is bound as a parameter. Sessions are matched by user name alone, since a session
/// lists the host it connected from, not the host pattern its account was created with.
const LIST_SESSIONS_SQL: &str = "SELECT id FROM information_schema.processlist \
     WHERE user = ? AND id <> CONNECTION_ID()";

/// An account written as `user` or `user@host`.
#[derive(Debug, PartialEq, Eq)]
struct Account<'a> {
    user: &'a str,
    host: &'a str,
}

impl<'a> Account<'a> {
    /// Splits at the last `@`. The connector's own admin login is refused: resetting it would cut
    /// off the connection that every later rotation depends on.
    fn parse(identity: &'a str, target: &Target<'_>) -> Result<Self, IntegrationError> {
        let (user, host) = match identity.rsplit_once('@') {
            Some((user, host)) => (user, host),
            None => (identity, ANY_HOST),
        };
        if user.is_empty() || host.is_empty() || identity.contains('\0') {
            return Err(account_error("InvalidAccountIdentity"));
        }
        if user == target.admin_user {
            return Err(account_error("AdminAccountNotRotatable"));
        }
        Ok(Self { user, host })
    }
}

/// A single-quoted string literal with backslashes escaped and quotes doubled. `None` if it holds
/// a NUL, which no quoting can carry.
fn quote_literal(value: &str) -> Option<String> {
    (!value.contains('\0')).then(|| {
        let escaped = value.replace('\\', "\\\\").replace('\'', "''");
        format!("'{escaped}'")
    })
}

/// Which server software answered, as far as `ALTER USER` is concerned.
#[derive(Debug, PartialEq, Eq)]
enum Flavor {
    /// MySQL 8.0.14 or later, which can drop the retained second password.
    MySqlWithDualPassword,
    MySql,
    MariaDb,
}

impl Flavor {
    fn from_version(version: &str) -> Self {
        if version.to_ascii_lowercase().contains("mariadb") {
            return Self::MariaDb;
        }
        let mut parts = version
            .split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .map(|p| p.parse::<u32>().unwrap_or(0));
        let numbers = (
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
        );
        if numbers >= (8, 0, 14) {
            Self::MySqlWithDualPassword
        } else {
            Self::MySql
        }
    }
}

/// Auth plugins for which `ALTER USER ... IDENTIFIED BY` on MySQL sets the password and keeps the
/// plugin.
const MYSQL_PASSWORD_PLUGINS: [&str; 3] = [
    "mysql_native_password",
    "caching_sha2_password",
    "sha256_password",
];

/// A way to log in to a MariaDB account.
#[derive(Debug, PartialEq, Eq)]
struct Mechanism {
    plugin: &'static str,
    /// Whether the mechanism checks a password, which a rotation sets.
    password: bool,
}

/// Plugins that can be set with `USING PASSWORD(...)` and the ones that take no password.
fn mariadb_mechanism(plugin: &str) -> Option<Mechanism> {
    let (plugin, password) = match plugin {
        "mysql_native_password" => ("mysql_native_password", true),
        "ed25519" => ("ed25519", true),
        "parsec" => ("parsec", true),
        "unix_socket" => ("unix_socket", false),
        _ => return None,
    };
    Some(Mechanism { plugin, password })
}

/// The login mechanisms of a MariaDB account, in the order `IDENTIFIED VIA ... OR ...` lists
/// them, read from its `mysql.global_priv` entry. The entry stores the chain rotated: the
/// top-level plugin is one of the mechanisms and `auth_or` lists the others, with an empty object
/// marking where the top-level one belongs. A shape or plugin this doesn't know is `None`.
fn mariadb_mechanisms(priv_json: &str) -> Option<Vec<Mechanism>> {
    let entry: serde_json::Value = serde_json::from_str(priv_json).ok()?;
    let top = mariadb_mechanism(entry.get("plugin")?.as_str()?)?;
    let Some(others) = entry.get("auth_or") else {
        return Some(vec![top]);
    };
    let mut top = Some(top);
    let mut chain = Vec::new();
    for other in others.as_array()? {
        let other = other.as_object()?;
        if other.is_empty() {
            chain.push(top.take()?);
        } else {
            chain.push(mariadb_mechanism(other.get("plugin")?.as_str()?)?);
        }
    }
    top.is_none().then_some(chain)
}

/// `ALTER USER` takes no bind parameters for the account or the password, so both are quoted
/// literals. MySQL keeps an account's plugin when only the password changes. MariaDB doesn't, and
/// would turn every account into `mysql_native_password`, so its statement names each mechanism
/// again.
fn alter_user_sql(
    account: &Account<'_>,
    password: &str,
    flavor: &Flavor,
    mechanisms: &[Mechanism],
) -> Option<String> {
    let user = format!(
        "{}@{}",
        quote_literal(account.user)?,
        quote_literal(account.host)?
    );
    let password = quote_literal(password)?;
    Some(match flavor {
        Flavor::MySqlWithDualPassword | Flavor::MySql => {
            format!("ALTER USER {user} IDENTIFIED BY {password}")
        }
        Flavor::MariaDb => {
            let chain: Vec<String> = mechanisms
                .iter()
                .map(|m| {
                    if m.password {
                        format!("{} USING PASSWORD({password})", m.plugin)
                    } else {
                        m.plugin.to_owned()
                    }
                })
                .collect();
            format!("ALTER USER {user} IDENTIFIED VIA {}", chain.join(" OR "))
        }
    })
}

/// Drops the secondary password that an earlier `RETAIN CURRENT PASSWORD` left on the account.
/// Without it that password stays valid after a rotation. The statement can't be combined with
/// `IDENTIFIED BY`, and it comes first so that a failure between the two leaves the current
/// password working.
fn discard_old_password_sql(account: &Account<'_>) -> Option<String> {
    Some(format!(
        "ALTER USER {}@{} DISCARD OLD PASSWORD",
        quote_literal(account.user)?,
        quote_literal(account.host)?
    ))
}

/// The longest password, in bytes, that the RSA exchange of a plaintext `caching_sha2_password`
/// login can carry: a 2048-bit key with OAEP holds 214 bytes, and the password goes with its
/// terminating NUL. The client library panics beyond it.
const MAX_PLAINTEXT_CACHING_SHA2_PASSWORD: usize = 213;

fn unsupported(kind: &'static str) -> Failure {
    Failure::Other(SafeDetail::from_kind(kind))
}

/// Inspects the server and the account, and returns the statements that set the password without
/// changing how the account logs in. Refuses what that can't be done for, without writing.
async fn plan(
    conn: &mut Conn,
    account: &Account<'_>,
    password: &str,
    tls: Tls<'_>,
) -> Result<Vec<String>, Failure> {
    // A server that is read-only for ordinary accounts still takes writes from an admin with
    // SUPER, so the write would succeed on a replica and be overwritten by replication.
    let read_only: Option<bool> = conn
        .query_first("SELECT @@global.read_only")
        .await
        .map_err(|e| mysql_failure(&e))?;
    if read_only == Some(true) {
        return Err(Failure::ReadOnly);
    }
    let version: Option<String> = conn
        .query_first("SELECT VERSION()")
        .await
        .map_err(|e| mysql_failure(&e))?;
    let flavor = Flavor::from_version(&version.unwrap_or_default());

    let mut mechanisms = Vec::new();
    if flavor == Flavor::MariaDb {
        let entry: Option<String> = conn
            .exec_first(MARIADB_AUTH_SQL, (account.user, account.host))
            .await
            .map_err(|e| mysql_failure(&e))?;
        let entry = entry.ok_or(Failure::AccountMissingOrRejected)?;
        mechanisms = mariadb_mechanisms(&entry)
            .ok_or_else(|| unsupported("UnsupportedAccountAuthentication"))?;
        if !mechanisms.iter().any(|m| m.password) {
            return Err(unsupported("AccountHasNoPassword"));
        }
    } else {
        let plugin: Option<String> = conn
            .exec_first(MYSQL_AUTH_SQL, (account.user, account.host))
            .await
            .map_err(|e| mysql_failure(&e))?;
        let plugin = plugin.ok_or(Failure::AccountMissingOrRejected)?;
        if !MYSQL_PASSWORD_PLUGINS.contains(&plugin.as_str()) {
            return Err(unsupported("UnsupportedAccountAuthentication"));
        }
        if plugin == "caching_sha2_password"
            && tls == Tls::Disabled
            && password.len() > MAX_PLAINTEXT_CACHING_SHA2_PASSWORD
        {
            return Err(unsupported("PasswordTooLongForPlaintextLogin"));
        }
    }
    let not_encodable = || unsupported("PasswordNotEncodable");
    let mut statements = Vec::new();
    if flavor == Flavor::MySqlWithDualPassword {
        statements.push(discard_old_password_sql(account).ok_or_else(not_encodable)?);
    }
    statements
        .push(alter_user_sql(account, password, &flavor, &mechanisms).ok_or_else(not_encodable)?);
    Ok(statements)
}

/// The account's login mechanisms as MariaDB stores them. The host is compared without regard to
/// case, as `ALTER USER` does.
const MARIADB_AUTH_SQL: &str =
    "SELECT Priv FROM mysql.global_priv WHERE User = ? AND LOWER(Host) = LOWER(?)";

const MYSQL_AUTH_SQL: &str =
    "SELECT plugin FROM mysql.user WHERE User = ? AND LOWER(Host) = LOWER(?)";

/// Maps a server error code to what it means for a rotation. Codes are listed in
/// <https://dev.mysql.com/doc/mysql-errors/8.0/en/server-error-reference.html>.
fn failure_from_error_code(code: u16) -> Failure {
    match code {
        // ER_ACCESS_DENIED_ERROR, ER_HOST_NOT_PRIVILEGED
        1045 | 1130 => Failure::AuthRejected,
        // ER_DBACCESS_DENIED_ERROR, ER_TABLEACCESS_DENIED_ERROR, ER_SPECIFIC_ACCESS_DENIED_ERROR,
        // ER_KILL_DENIED_ERROR, ER_PROCACCESS_DENIED_ERROR
        1044 | 1142 | 1227 | 1095 | 1370 => Failure::PermissionDenied,
        // ER_PASSWORD_NO_MATCH: the account to alter doesn't exist
        1133 => Failure::AccountNotFound,
        // ER_CANNOT_USER: the account doesn't exist, or on MariaDB the policy plugin refused it
        1396 => Failure::AccountMissingOrRejected,
        // ER_NOT_VALID_PASSWORD: validate_password or simple_password_check refused it;
        // ER_CREDENTIALS_CONTRADICT_TO_HISTORY: the password is in the account's history
        1819 | 3638 => Failure::PasswordPolicy,
        // ER_OPTION_PREVENTS_STATEMENT: read-only server
        1290 => Failure::ReadOnly,
        // ER_SERVER_SHUTDOWN: can arrive after the statement committed
        1053 => Failure::ServerShutdown,
        // ER_CON_COUNT_ERROR, ER_LOCK_WAIT_TIMEOUT, ER_LOCK_DEADLOCK,
        // ER_TOO_MANY_USER_CONNECTIONS, and MariaDB's ER_STATEMENT_TIMEOUT: the statement was
        // stopped before it took effect
        1040 | 1205 | 1213 | 1203 | 1969 => Failure::Busy,
        other => Failure::Other(SafeDetail::from_mysql_error_code(other)),
    }
}

fn mysql_failure(err: &Error) -> Failure {
    match err {
        Error::Server(e) => failure_from_error_code(e.code),
        Error::Io(IoError::Tls(_)) => Failure::Tls,
        // The TLS handshake runs inside the socket, so a refused certificate surfaces as an I/O
        // error wrapping the rustls error.
        Error::Io(IoError::Io(e))
            if e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>()) =>
        {
            Failure::Tls
        }
        Error::Io(IoError::Io(e)) => Failure::Network(io_kind_name(e.kind())),
        Error::Driver(mysql_async::DriverError::NoClientSslFlagFromServer) => Failure::Tls,
        Error::Driver(mysql_async::DriverError::ConnectionClosed) => {
            Failure::Network("ConnectionClosed")
        }
        Error::Driver(
            mysql_async::DriverError::UnknownAuthPlugin { .. }
            | mysql_async::DriverError::CleartextPluginDisabled
            | mysql_async::DriverError::MysqlOldPasswordDisabled,
        ) => Failure::Other(SafeDetail::from_kind("UnsupportedAuthPlugin")),
        Error::Url(_) => Failure::Config("InvalidDbSettings"),
        Error::Driver(_) | Error::Other(_) => Failure::Other(SafeDetail::from_kind("ClientError")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::{ResolvedCredentials, env::*};

    fn creds() -> ResolvedCredentials {
        let mut c = ResolvedCredentials::new();
        for (k, v) in [
            (DB_ENGINE_SUFFIX, "mysql"),
            (DB_HOST_SUFFIX, "db"),
            (DB_ADMIN_USER_SUFFIX, "rotator"),
            (DB_ADMIN_PASSWORD_SUFFIX, "x"),
        ] {
            c.insert(k.into(), v.into());
        }
        c
    }

    #[test]
    fn literals_escape_backslashes_and_quotes() {
        assert_eq!(quote_literal("plain").as_deref(), Some("'plain'"));
        assert_eq!(quote_literal("it's").as_deref(), Some("'it''s'"));
        assert_eq!(quote_literal("a\\b").as_deref(), Some("'a\\\\b'"));
        assert_eq!(quote_literal("\\'").as_deref(), Some("'\\\\'''"));
        assert_eq!(quote_literal("a\0b"), None);
    }

    const NATIVE: Mechanism = Mechanism {
        plugin: "mysql_native_password",
        password: true,
    };

    #[test]
    fn alter_user_quotes_account_and_password() {
        let account = Account {
            user: "a'b",
            host: "10.%",
        };
        assert_eq!(
            alter_user_sql(&account, "p\\w'd", &Flavor::MySql, &[]).as_deref(),
            Some("ALTER USER 'a''b'@'10.%' IDENTIFIED BY 'p\\\\w''d'")
        );
        assert_eq!(alter_user_sql(&account, "x\0", &Flavor::MySql, &[]), None);
    }

    #[test]
    fn an_injection_attempt_stays_inside_the_literal() {
        let account = Account {
            user: "x' IDENTIFIED BY 'y'; DROP USER 'z",
            host: "%",
        };
        let sql = alter_user_sql(&account, "pw", &Flavor::MySql, &[]).unwrap();
        assert_eq!(
            sql,
            "ALTER USER 'x'' IDENTIFIED BY ''y''; DROP USER ''z'@'%' IDENTIFIED BY 'pw'"
        );
    }

    #[test]
    fn mysql_8_discards_the_retained_old_password_in_its_own_statement() {
        let account = Account {
            user: "a'p",
            host: "%",
        };
        assert_eq!(
            discard_old_password_sql(&account).as_deref(),
            Some("ALTER USER 'a''p'@'%' DISCARD OLD PASSWORD")
        );
        assert_eq!(
            alter_user_sql(&account, "pw", &Flavor::MySqlWithDualPassword, &[]).as_deref(),
            Some("ALTER USER 'a''p'@'%' IDENTIFIED BY 'pw'")
        );
    }

    #[test]
    fn the_flavor_follows_the_version_string() {
        assert_eq!(
            Flavor::from_version("8.0.14"),
            Flavor::MySqlWithDualPassword
        );
        assert_eq!(Flavor::from_version("8.4.3"), Flavor::MySqlWithDualPassword);
        assert_eq!(
            Flavor::from_version("9.1.0-cloud"),
            Flavor::MySqlWithDualPassword
        );
        assert_eq!(Flavor::from_version("8.0.13"), Flavor::MySql);
        assert_eq!(Flavor::from_version("5.7.44-log"), Flavor::MySql);
        assert_eq!(Flavor::from_version(""), Flavor::MySql);
        assert_eq!(
            Flavor::from_version("11.8.10-MariaDB-ubu2404"),
            Flavor::MariaDb
        );
        assert_eq!(Flavor::from_version("10.11.6-mariadb"), Flavor::MariaDb);
        // MariaDB's compatibility prefix looks like an old MySQL version
        assert_eq!(
            Flavor::from_version("5.5.5-10.6.12-MariaDB"),
            Flavor::MariaDb
        );
    }

    fn chain(priv_json: &str) -> Option<Vec<(&'static str, bool)>> {
        Some(
            mariadb_mechanisms(priv_json)?
                .into_iter()
                .map(|m| (m.plugin, m.password))
                .collect(),
        )
    }

    #[test]
    fn a_mariadb_chain_is_read_back_in_statement_order() {
        // As MariaDB 11.8 stores `a OR b OR c`: the top level holds b and `{}` marks its place.
        let three = r#"{"access":0,"plugin":"mysql_native_password","authentication_string":"*B6",
            "auth_or":[{"plugin":"unix_socket"},{},{"plugin":"ed25519","authentication_string":"x"}]}"#;
        assert_eq!(
            chain(three),
            Some(vec![
                ("unix_socket", false),
                ("mysql_native_password", true),
                ("ed25519", true)
            ])
        );
        let two = r#"{"plugin":"unix_socket","auth_or":[{"plugin":"ed25519"},{}]}"#;
        assert_eq!(
            chain(two),
            Some(vec![("ed25519", true), ("unix_socket", false)])
        );
        assert_eq!(
            chain(r#"{"plugin":"parsec","authentication_string":"P0:x"}"#),
            Some(vec![("parsec", true)])
        );
        assert_eq!(
            chain(r#"{"plugin":"unix_socket"}"#),
            Some(vec![("unix_socket", false)])
        );
    }

    #[test]
    fn a_mariadb_account_that_cannot_be_rebuilt_is_not_guessed_at() {
        for unknown in [
            "not json",
            "{}",
            r#"{"plugin":"pam"}"#,
            r#"{"plugin":"unix_socket","auth_or":[{"plugin":"gssapi"},{}]}"#,
            // the top-level entry has no marked place
            r#"{"plugin":"unix_socket","auth_or":[{"plugin":"ed25519"}]}"#,
            r#"{"plugin":"unix_socket","auth_or":"x"}"#,
        ] {
            assert_eq!(chain(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn mariadb_statements_name_every_mechanism_again() {
        let account = Account {
            user: "app",
            host: "%",
        };
        let ed = Mechanism {
            plugin: "ed25519",
            password: true,
        };
        let socket = Mechanism {
            plugin: "unix_socket",
            password: false,
        };
        assert_eq!(
            alter_user_sql(&account, "p'w", &Flavor::MariaDb, &[ed]).as_deref(),
            Some("ALTER USER 'app'@'%' IDENTIFIED VIA ed25519 USING PASSWORD('p''w')")
        );
        assert_eq!(
            alter_user_sql(&account, "pw", &Flavor::MariaDb, &[socket, NATIVE]).as_deref(),
            Some(
                "ALTER USER 'app'@'%' IDENTIFIED VIA unix_socket OR mysql_native_password \
                 USING PASSWORD('pw')"
            )
        );
    }

    #[test]
    fn the_admin_session_pins_a_safe_charset_first() {
        let c = creds();
        let t = Target::resolve(&c).unwrap();
        let admin = MySqlDriver::options(&t, "rotator", "x", true).unwrap();
        assert_eq!(admin.init()[0], "SET NAMES utf8mb4");
        assert!(admin.init().contains(&CLEAR_BACKSLASH_MODE.to_owned()));
    }

    #[test]
    fn accounts_split_at_the_last_at_sign() {
        let c = creds();
        let t = Target::resolve(&c).unwrap();
        assert_eq!(
            Account::parse("app", &t).unwrap(),
            Account {
                user: "app",
                host: "%"
            }
        );
        assert_eq!(
            Account::parse("app@10.0.0.%", &t).unwrap(),
            Account {
                user: "app",
                host: "10.0.0.%"
            }
        );
        assert_eq!(
            Account::parse("a@b@host", &t).unwrap(),
            Account {
                user: "a@b",
                host: "host"
            }
        );
    }

    #[test]
    fn malformed_and_admin_accounts_are_refused() {
        let c = creds();
        let t = Target::resolve(&c).unwrap();
        for bad in ["", "@host", "app@", "a\0b"] {
            let err = Account::parse(bad, &t).expect_err(bad);
            assert_eq!(err.detail.as_str(), "error kind: InvalidAccountIdentity");
        }
        for admin in ["rotator", "rotator@%", "rotator@localhost"] {
            let err = Account::parse(admin, &t).expect_err(admin);
            assert_eq!(err.detail.as_str(), "error kind: AdminAccountNotRotatable");
        }
    }

    #[test]
    fn the_admin_session_bounds_the_statement_below_the_client_limit() {
        assert_eq!(
            statement_limits_sql(),
            "SET SESSION lock_wait_timeout = 20 /*M! , max_statement_time = 20 */"
        );
        let c = creds();
        let t = Target::resolve(&c).unwrap();
        let admin = MySqlDriver::options(&t, "rotator", "x", true).unwrap();
        assert!(admin.init().contains(&statement_limits_sql()));
        let rotated = MySqlDriver::options(&t, "app", "x", false).unwrap();
        assert!(rotated.init().is_empty());
    }

    #[test]
    fn the_session_listing_binds_the_user() {
        assert!(LIST_SESSIONS_SQL.contains("user = ?"));
        assert!(LIST_SESSIONS_SQL.contains("id <> CONNECTION_ID()"));
    }

    #[test]
    fn error_codes_map_to_what_they_mean() {
        assert_eq!(failure_from_error_code(1045), Failure::AuthRejected);
        assert_eq!(failure_from_error_code(1227), Failure::PermissionDenied);
        assert_eq!(failure_from_error_code(1044), Failure::PermissionDenied);
        assert_eq!(
            failure_from_error_code(1396),
            Failure::AccountMissingOrRejected
        );
        assert_eq!(failure_from_error_code(1133), Failure::AccountNotFound);
        assert_eq!(failure_from_error_code(1819), Failure::PasswordPolicy);
        assert_eq!(failure_from_error_code(3638), Failure::PasswordPolicy);
        assert_eq!(failure_from_error_code(1290), Failure::ReadOnly);
        assert_eq!(failure_from_error_code(1040), Failure::Busy);
        assert_eq!(failure_from_error_code(1213), Failure::Busy);
        assert_eq!(failure_from_error_code(1205), Failure::Busy);
        assert_eq!(failure_from_error_code(1969), Failure::Busy);
        assert_eq!(failure_from_error_code(1053), Failure::ServerShutdown);
        assert_eq!(
            failure_from_error_code(1064),
            Failure::Other(SafeDetail::from_mysql_error_code(1064))
        );
    }

    #[test]
    fn client_side_errors_map_to_fixed_kinds() {
        let closed = Error::Driver(mysql_async::DriverError::ConnectionClosed);
        assert_eq!(mysql_failure(&closed), Failure::Network("ConnectionClosed"));
        let no_tls = Error::Driver(mysql_async::DriverError::NoClientSslFlagFromServer);
        assert_eq!(mysql_failure(&no_tls), Failure::Tls);
        let untrusted = Error::Io(IoError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        )));
        assert_eq!(mysql_failure(&untrusted), Failure::Tls);
        let refused = Error::Io(IoError::Io(std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused,
        )));
        assert_eq!(
            mysql_failure(&refused),
            Failure::Network("ConnectionRefused")
        );
    }
}
