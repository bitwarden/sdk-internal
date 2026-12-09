use std::path::PathBuf;

use async_trait::async_trait;
use mysql_async::{Conn, Error, IoError, Opts, OptsBuilder, SslOpts, prelude::Queryable as _};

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
            Conn::new(opts).await.map_err(|e| mysql_failure(&e))
        })
        .await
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
        let statement = alter_user_sql(&account, new_password)
            .ok_or_else(|| account_error("PasswordNotEncodable"))?;
        let mut conn = Self::connect(target, target.admin_user, target.admin_password, true)
            .await
            .map_err(|f| f.into_error(Phase::BeforeWrite, Role::Admin))?;
        let written = bounded(TIMEOUTS.operation, async {
            conn.query_drop(&statement)
                .await
                .map_err(|e| mysql_failure(&e))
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

/// `ALTER USER` takes no bind parameters for the account or the password, so both are quoted
/// literals.
fn alter_user_sql(account: &Account<'_>, password: &str) -> Option<String> {
    Some(format!(
        "ALTER USER {}@{} IDENTIFIED BY {}",
        quote_literal(account.user)?,
        quote_literal(account.host)?,
        quote_literal(password)?
    ))
}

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

    #[test]
    fn alter_user_quotes_account_and_password() {
        let account = Account {
            user: "a'b",
            host: "10.%",
        };
        assert_eq!(
            alter_user_sql(&account, "p\\w'd").as_deref(),
            Some("ALTER USER 'a''b'@'10.%' IDENTIFIED BY 'p\\\\w''d'")
        );
        assert_eq!(alter_user_sql(&account, "x\0"), None);
    }

    #[test]
    fn an_injection_attempt_stays_inside_the_literal() {
        let account = Account {
            user: "x' IDENTIFIED BY 'y'; DROP USER 'z",
            host: "%",
        };
        let sql = alter_user_sql(&account, "pw").unwrap();
        assert_eq!(
            sql,
            "ALTER USER 'x'' IDENTIFIED BY ''y''; DROP USER ''z'@'%' IDENTIFIED BY 'pw'"
        );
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
