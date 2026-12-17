use std::{
    cell::Cell,
    pin::Pin,
    sync::Once,
    task::{Context, Poll},
};

use async_trait::async_trait;
use mysql_async::{Conn, Error, IoError, Opts, OptsBuilder, SslOpts, prelude::Queryable as _};
use tokio::task::JoinHandle;

use super::{
    Driver, TIMEOUTS, account_error,
    failure::{Failure, Phase, Role, bounded, io_error_name},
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
                    // The client is handed the bytes that were checked, not the path, so the file
                    // can't change or disappear between the check and the handshake.
                    let pem = tls::read_pem(path)?;
                    tls::parse_anchors(&pem)?;
                    ssl = ssl.with_root_certs(vec![pem.into()]);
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

    /// Whether a login from this host lands on `account`, going by the account's host pattern and
    /// the host the admin session connects from. A refused login says nothing about the account
    /// when another one fits better, or none does. Any doubt counts as yes.
    async fn reaches_account(target: &Target<'_>, account: &Account) -> bool {
        let Ok(mut conn) =
            Self::connect(target, target.admin_user, target.admin_password, true).await
        else {
            return true;
        };
        let reaches = bounded(TIMEOUTS.operation, async {
            let version: Option<String> = conn
                .query_first("SELECT VERSION()")
                .await
                .map_err(|e| mysql_failure(&e))?;
            let hosts_sql = match Flavor::from_version(&version.unwrap_or_default()) {
                Flavor::MariaDb => MARIADB_HOSTS_SQL,
                _ => MYSQL_HOSTS_SQL,
            };
            let hosts: Vec<String> = conn
                .exec(hosts_sql, (&account.user,))
                .await
                .map_err(|e| mysql_failure(&e))?;
            let own: Option<String> = conn
                .query_first(OWN_HOST_SQL)
                .await
                .map_err(|e| mysql_failure(&e))?;
            Ok(own.is_none_or(|own| account.owns_session(&hosts, &own)))
        })
        .await;
        close(conn).await;
        reaches.unwrap_or(true)
    }

    pub(super) async fn connect(
        target: &Target<'_>,
        user: &str,
        password: &str,
        as_admin: bool,
    ) -> Result<Conn, Failure> {
        crate::install_default_crypto_provider();
        let opts = Self::options(target, user, password, as_admin)?;
        bounded(TIMEOUTS.connect, async {
            // The client library panics, instead of failing, on a few server answers it can't
            // handle: an ed25519 or parsec login without the matching feature, a password too
            // long for the RSA exchange of a plaintext `caching_sha2_password` login, a malformed
            // public key. A separate task turns such a panic into an error, so it can't unwind
            // through the connector.
            let mut task = AbortOnDrop(tokio::spawn(Contained::new(Conn::new(opts))));
            match (&mut task.0).await {
                Ok(connected) => connected.map_err(|e| mysql_failure(&e)),
                Err(e) if e.is_panic() => Err(Failure::Other(SafeDetail::from_kind("ClientPanic"))),
                Err(_) => Err(Failure::Other(SafeDetail::from_kind("ClientError"))),
            }
        })
        .await
    }
}

thread_local! {
    static POLLING_CONTAINED: Cell<bool> = const { Cell::new(false) };
}

/// Runs the client library's connection future so that a panic in it stays out of stderr. The
/// panic is caught by the task and reported as `ClientPanic`, but the default panic hook would
/// still print its message, unformatted and with whatever the library put in it, next to the
/// connector's logs.
struct Contained<F>(Pin<Box<F>>);

impl<F: Future> Contained<F> {
    fn new(inner: F) -> Self {
        static INSTALL_HOOK: Once = Once::new();
        INSTALL_HOOK.call_once(|| {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                if POLLING_CONTAINED.get() {
                    tracing::warn!(
                        location = info
                            .location()
                            .map(|l| format!("{}:{}", l.file(), l.line())),
                        "the MySQL client library panicked"
                    );
                } else {
                    previous(info);
                }
            }));
        });
        Self(Box::pin(inner))
    }
}

impl<F: Future> Future for Contained<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // Restored on drop, so a worker thread that unwinds out of the poll doesn't keep other
        // tasks' panics hidden.
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                POLLING_CONTAINED.set(self.0);
            }
        }
        let _restore = Restore(POLLING_CONTAINED.replace(true));
        self.0.as_mut().poll(cx)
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
        let Planned { statements, flavor } = match planned {
            Ok(planned) => planned,
            Err(f) => {
                close(conn).await;
                return Err(f.into_error(Phase::BeforeWrite, Role::Admin));
            }
        };
        let written = bounded(TIMEOUTS.operation, async {
            for statement in &statements {
                conn.query_drop(statement)
                    .await
                    .map_err(|e| write_failure(&e, &flavor))?;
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
        // A login names no host: the server picks the account whose host pattern fits this
        // client. The account it picked is checked, because a login that reached another
        // account with the same user name proves nothing about this one.
        let account = Account::parse(identity, target)?;
        let as_error = |f: Failure| f.into_error(Phase::AfterWrite, Role::Rotated);
        // The database privilege check comes after authentication, so an account that may not open
        // the configured database has still proven the password.
        let mut conn = match Self::connect(target, &account.user, new_password, false).await {
            Ok(conn) => conn,
            Err(Failure::PermissionDenied) => return Ok(()),
            Err(Failure::AuthRejected | Failure::HostNotAllowed)
                if !Self::reaches_account(target, &account).await =>
            {
                return Err(as_error(Failure::AccountNotReachable));
            }
            Err(f) => return Err(as_error(f)),
        };
        let matched = bounded(TIMEOUTS.operation, async {
            conn.query_first::<String, _>("SELECT CURRENT_USER()")
                .await
                .map_err(|e| mysql_failure(&e))
        })
        .await;
        close(conn).await;
        match matched.map_err(as_error)? {
            Some(matched) if account.is_matched_by(&matched) => Ok(()),
            _ => Err(as_error(Failure::AccountNotReachable)),
        }
    }

    async fn terminate_sessions(
        &self,
        target: &Target<'_>,
        identity: &str,
    ) -> Result<(), IntegrationError> {
        let account = Account::parse(identity, target)?;
        let as_error = |f: Failure| f.into_error(Phase::AfterWrite, Role::Admin);
        // A netmask can't be compared with the host a session lists.
        if account.host.contains('/') {
            return Err(as_error(unsupported("UnsupportedHostPattern")));
        }
        let mut conn = Self::connect(target, target.admin_user, target.admin_password, true)
            .await
            .map_err(as_error)?;
        let killed = bounded(TIMEOUTS.operation, async {
            terminate(&mut conn, &account).await
        })
        .await;
        close(conn).await;
        killed.map_err(as_error)
    }
}

/// Ends the sessions of the account, and keeps going when the server refuses one of them.
async fn terminate(conn: &mut Conn, account: &Account) -> Result<(), Failure> {
    let version: Option<String> = conn
        .query_first("SELECT VERSION()")
        .await
        .map_err(|e| mysql_failure(&e))?;
    let flavor = Flavor::from_version(&version.unwrap_or_default());
    // Without PROCESS the list holds only the admin's own sessions, so an empty list would say
    // nothing about the account.
    if !has_process_privilege(conn, &flavor).await? {
        return Err(Failure::PermissionDenied);
    }
    let sessions: Vec<(u64, String)> = conn
        .exec(LIST_SESSIONS_SQL, (&account.user,))
        .await
        .map_err(|e| mysql_failure(&e))?;
    let hosts_sql = match flavor {
        Flavor::MariaDb => MARIADB_HOSTS_SQL,
        _ => MYSQL_HOSTS_SQL,
    };
    let hosts: Vec<String> = conn
        .exec(hosts_sql, (&account.user,))
        .await
        .map_err(|e| mysql_failure(&e))?;
    let (mut killed, mut refused) = (0_usize, None);
    for (id, host) in sessions {
        if !account.owns_session(&hosts, &host) {
            continue;
        }
        // `id` is a number read back from the server, so formatting it is safe.
        match conn.query_drop(format!("KILL CONNECTION {id}")).await {
            Ok(()) => killed += 1,
            // The session ended before it was killed, which is the goal.
            Err(Error::Server(e)) if e.code == ER_NO_SUCH_THREAD => {}
            Err(e) => {
                let failure = mysql_failure(&e);
                let gone = matches!(failure, Failure::Network(_) | Failure::Tls);
                refused.get_or_insert(failure);
                if gone {
                    break;
                }
            }
        }
    }
    if let Some(failure) = refused {
        return Err(if killed > 0 {
            unsupported("SessionsPartiallyTerminated")
        } else {
            failure
        });
    }
    // A kill reaches the node that answered, and the account may have sessions on others.
    if has_other_nodes(conn).await {
        return Err(unsupported("OtherClusterNodesNotReached"));
    }
    Ok(())
}

/// Whether the admin sees every session, which takes the global `PROCESS` privilege, held
/// directly or through a role.
async fn has_process_privilege(conn: &mut Conn, flavor: &Flavor) -> Result<bool, Failure> {
    let grants: Vec<String> = conn
        .query("SHOW GRANTS FOR CURRENT_USER()")
        .await
        .map_err(|e| mysql_failure(&e))?;
    let (process, roles) = scan_grants(&grants);
    if process || roles.is_empty() {
        return Ok(process);
    }
    // A role the account may take but hasn't activated grants nothing in this session, so only
    // the active ones count.
    let current: Option<String> = conn
        .query_first("SELECT CURRENT_ROLE()")
        .await
        .map_err(|e| mysql_failure(&e))?;
    let active = active_roles(roles, current.as_deref().unwrap_or_default());
    if active.is_empty() {
        return Ok(false);
    }
    let roles = active;
    // The server prints role names already quoted.
    let grants: Vec<String> = match flavor {
        Flavor::MariaDb => {
            let mut all = Vec::new();
            for role in roles {
                let granted: Vec<String> = conn
                    .query(format!("SHOW GRANTS FOR {role}"))
                    .await
                    .map_err(|e| mysql_failure(&e))?;
                all.extend(granted);
            }
            all
        }
        _ => conn
            .query(format!(
                "SHOW GRANTS FOR CURRENT_USER() USING {}",
                roles.join(", ")
            ))
            .await
            .map_err(|e| mysql_failure(&e))?,
    };
    Ok(scan_grants(&grants).0)
}

/// The roles, as the server printed them, that `CURRENT_ROLE()` lists as active in the session.
/// MySQL lists quoted `` `role`@`host` `` names, MariaDB the bare name of its one active role, so
/// both sides are compared without quoting.
fn active_roles(granted: Vec<String>, current: &str) -> Vec<String> {
    let bare = |s: &str| s.replace('`', "");
    let current: Vec<String> = current.split(',').map(|r| bare(r.trim())).collect();
    granted
        .into_iter()
        .filter(|role| current.contains(&bare(role)))
        .collect()
}

/// Whether the grants hold `PROCESS` on all databases, and the roles they grant, as the server
/// printed them.
fn scan_grants(grants: &[String]) -> (bool, Vec<String>) {
    let (mut process, mut roles) = (false, Vec::new());
    for grant in grants {
        let Some(body) = grant.strip_prefix("GRANT ") else {
            continue;
        };
        match body.split_once(" ON ") {
            Some((privileges, rest)) if rest.starts_with("*.* TO ") => {
                process |= privileges
                    .split(',')
                    .map(|p| p.trim().to_ascii_uppercase())
                    .any(|p| p == "PROCESS" || p == "ALL PRIVILEGES" || p == "ALL");
            }
            Some(_) => {}
            None => {
                if let Some((role, _)) = body.split_once(" TO ") {
                    roles.push(role.to_owned());
                }
            }
        }
    }
    (process, roles)
}

/// Whether the server is one node of a Galera cluster or a Group Replication group, which the
/// connector can't follow with a `KILL`. Not being able to tell counts as a single server.
async fn has_other_nodes(conn: &mut Conn) -> bool {
    let galera: Result<Option<(String, String)>, _> = conn
        .query_first("SHOW GLOBAL STATUS LIKE 'wsrep_cluster_size'")
        .await;
    if let Ok(Some((_, size))) = galera
        && size.parse::<u32>().is_ok_and(|n| n > 1)
    {
        return true;
    }
    let group: Result<Option<u64>, _> = conn
        .query_first("SELECT COUNT(*) FROM performance_schema.replication_group_members")
        .await;
    matches!(group, Ok(Some(n)) if n > 1)
}

/// Best effort, and bounded because a peer that stopped reading can stall the close handshake.
async fn close(conn: Conn) {
    drop(tokio::time::timeout(TIMEOUTS.close, conn.disconnect()).await);
}

/// The processlist compares `user` without regard to case and accents and ignoring trailing
/// spaces, so `app`, `APP` and `àpp` would all match; casting the parameter to `BINARY` makes the
/// comparison exact, as it is for accounts. The host column holds the client address and port,
/// not the host pattern of the account, so the pattern is matched by [`Account::owns_session`].
const LIST_SESSIONS_SQL: &str = "SELECT id, host FROM information_schema.processlist \
     WHERE user = CAST(? AS BINARY) AND id <> CONNECTION_ID()";

/// The host this connection came from, as the processlist lists it.
const OWN_HOST_SQL: &str =
    "SELECT host FROM information_schema.processlist WHERE id = CONNECTION_ID()";

/// The host patterns of the accounts that share a user name.
const MYSQL_HOSTS_SQL: &str = "SELECT Host FROM mysql.user WHERE User = CAST(? AS BINARY)";
const MARIADB_HOSTS_SQL: &str = "SELECT Host FROM mysql.global_priv WHERE User = CAST(? AS BINARY)";

/// An account written as `user`, `user@host` or in MySQL's quoted notation, `'user'@'host'`.
#[derive(Debug, PartialEq, Eq)]
struct Account {
    user: String,
    host: String,
}

const QUOTES: [char; 3] = ['\'', '"', '`'];

/// Reads a string in `quote`s from the start of `text`, where a doubled quote stands for itself
/// and a backslash is an ordinary character. Returns the value and what follows the closing
/// quote.
fn unquote(text: &str) -> Option<(String, &str)> {
    let quote = text.chars().next().filter(|c| QUOTES.contains(c))?;
    let mut rest = text.strip_prefix(quote)?;
    let mut value = String::new();
    loop {
        let (chunk, after) = rest.split_once(quote)?;
        value.push_str(chunk);
        match after.strip_prefix(quote) {
            Some(doubled) => {
                value.push(quote);
                rest = doubled;
            }
            None => return Some((value, after)),
        }
    }
}

impl Account {
    /// A quoted user may hold `@`, and so may an unquoted one when a host follows, since an
    /// unquoted identity splits at its last `@`. A bare user means any host.
    ///
    /// Names that start or end in whitespace are refused. MySQL compares account names with PAD
    /// SPACE, so `rotator ` is the account `rotator` to the server but a different string here.
    ///
    /// The connector's own admin login is refused: resetting it would cut off the connection
    /// that every later rotation depends on.
    fn parse(identity: &str, target: &Target<'_>) -> Result<Self, IntegrationError> {
        let invalid = || account_error("InvalidAccountIdentity");
        let (user, host) = if identity.starts_with(QUOTES) {
            let (user, rest) = unquote(identity).ok_or_else(invalid)?;
            match rest.strip_prefix('@') {
                None if rest.is_empty() => (user, ANY_HOST.to_owned()),
                None => return Err(invalid()),
                Some(host) => (user, Self::host(host).ok_or_else(invalid)?),
            }
        } else if let Some((user, host)) = Self::quoted_host_split(identity) {
            (user, host)
        } else {
            match identity.rsplit_once('@') {
                Some((user, host)) => (user.to_owned(), host.to_owned()),
                None => (identity.to_owned(), ANY_HOST.to_owned()),
            }
        };
        let padded = |name: &str| name.trim() != name;
        if user.is_empty()
            || host.is_empty()
            || padded(&user)
            || padded(&host)
            || identity.contains('\0')
        {
            return Err(invalid());
        }
        if user == target.admin_user {
            return Err(account_error("AdminAccountNotRotatable"));
        }
        Ok(Self { user, host })
    }

    /// Whether `current_user`, as `CURRENT_USER()` prints it, is this account.
    fn is_matched_by(&self, current_user: &str) -> bool {
        current_user
            .rsplit_once('@')
            .is_some_and(|(user, host)| user == self.user && host.eq_ignore_ascii_case(&self.host))
    }

    /// Whether a session that connected from `session_host` (`address:port`) belongs to this
    /// account: its host pattern fits, and no other account of the same user name with a more
    /// specific pattern fits too, since the server would have picked that one.
    fn owns_session(&self, all_hosts: &[String], session_host: &str) -> bool {
        let client = strip_port(session_host);
        let specificity = |pattern: &str| {
            let literal = pattern.chars().filter(|c| !matches!(c, '%' | '_')).count();
            (literal == pattern.chars().count(), literal)
        };
        host_matches(&self.host, client)
            && !all_hosts.iter().any(|other| {
                !other.eq_ignore_ascii_case(&self.host)
                    && host_matches(other, client)
                    && specificity(other) > specificity(&self.host)
            })
    }

    fn host(text: &str) -> Option<String> {
        if text.starts_with(QUOTES) {
            let (host, rest) = unquote(text)?;
            rest.is_empty().then_some(host)
        } else {
            Some(text.to_owned())
        }
    }

    /// `user@'host'`: an unquoted user with a quoted host.
    fn quoted_host_split(identity: &str) -> Option<(String, String)> {
        if !identity.ends_with(QUOTES) {
            return None;
        }
        identity.match_indices('@').find_map(|(at, _)| {
            let (user, host) = identity.split_at_checked(at)?;
            let (host, rest) = unquote(host.strip_prefix('@')?)?;
            rest.is_empty().then(|| (user.to_owned(), host))
        })
    }
}

/// The address of a processlist host, without the port the client connected from.
pub(super) fn strip_port(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((address, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            address
        }
        _ => host,
    }
}

/// Matches a host pattern, where `%` stands for any run of characters and `_` for one, without
/// regard to case. It is iterative and remembers only the last `%`, so the work is at most the
/// pattern length times the host length and the stack does not grow with the pattern.
fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let host: Vec<char> = host.chars().collect();
    let (mut p, mut h) = (0, 0);
    // Where the last `%` sits in the pattern, and how much of the host it has swallowed so far.
    let mut backtrack: Option<(usize, usize)> = None;
    while h < host.len() {
        match pattern.get(p) {
            Some('%') => {
                backtrack = Some((p, h));
                p += 1;
            }
            Some(c) if *c == '_' || c.eq_ignore_ascii_case(&host[h]) => {
                p += 1;
                h += 1;
            }
            _ => match backtrack {
                Some((star, swallowed)) => {
                    backtrack = Some((star, swallowed + 1));
                    p = star + 1;
                    h = swallowed + 1;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|c| *c == '%')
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
    account: &Account,
    password: &str,
    flavor: &Flavor,
    mechanisms: &[Mechanism],
) -> Option<String> {
    let user = format!(
        "{}@{}",
        quote_literal(&account.user)?,
        quote_literal(&account.host)?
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
fn discard_old_password_sql(account: &Account) -> Option<String> {
    Some(format!(
        "ALTER USER {}@{} DISCARD OLD PASSWORD",
        quote_literal(&account.user)?,
        quote_literal(&account.host)?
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
    account: &Account,
    password: &str,
    tls: Tls<'_>,
) -> Result<Planned, Failure> {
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
            .exec_first(MARIADB_AUTH_SQL, (&account.user, &account.host))
            .await
            .map_err(|e| account_read_failure(&e))?;
        let entry = entry.ok_or(Failure::AccountMissingOrRejected)?;
        mechanisms = mariadb_mechanisms(&entry)
            .ok_or_else(|| unsupported("UnsupportedAccountAuthentication"))?;
        if !mechanisms.iter().any(|m| m.password) {
            return Err(unsupported("AccountHasNoPassword"));
        }
    } else {
        let plugin: Option<String> = conn
            .exec_first(MYSQL_AUTH_SQL, (&account.user, &account.host))
            .await
            .map_err(|e| account_read_failure(&e))?;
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
    Ok(Planned { statements, flavor })
}

/// What [`plan`] decided to send, and the server software it is for.
struct Planned {
    statements: Vec<String>,
    flavor: Flavor,
}

/// The server's answer to a password statement. MariaDB refuses a password that its policy
/// plugin dislikes with the code it also uses for a missing account, but the account was read
/// just before, so here the password is what was refused.
fn write_failure(err: &Error, flavor: &Flavor) -> Failure {
    match mysql_failure(err) {
        Failure::AccountMissingOrRejected if *flavor == Flavor::MariaDb => Failure::PasswordPolicy,
        other => other,
    }
}

/// The server's answer to reading the account's authentication. A refusal there means the admin
/// lacks `SELECT` on `mysql.user` or `mysql.global_priv`, which `CREATE USER` alone doesn't give,
/// so it is named apart from the write being refused.
fn account_read_failure(err: &Error) -> Failure {
    match mysql_failure(err) {
        Failure::PermissionDenied => unsupported("AdminCannotReadAccounts"),
        other => other,
    }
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
        // ER_ACCESS_DENIED_ERROR
        1045 => Failure::AuthRejected,
        // ER_HOST_NOT_PRIVILEGED: no account fits the client's host
        1130 => Failure::HostNotAllowed,
        // ER_HOST_IS_BLOCKED: too many aborted connections from this host, until FLUSH HOSTS
        1129 => Failure::HostBlocked,
        // ER_MUST_CHANGE_PASSWORD_LOGIN, ER_MUST_CHANGE_PASSWORD, ER_ACCOUNT_HAS_BEEN_LOCKED,
        // ER_USER_ACCESS_DENIED_FOR_USER_ACCOUNT_BLOCKED_BY_PASSWORD_LOCK, and MariaDB's
        // ER_ACCOUNT_HAS_BEEN_LOCKED and ER_PASSWORD_EXPIRE_ANONYMOUS_USER-style expiry
        1862 | 1820 | 3118 | 3955 | 4150 | 4151 => Failure::AccountUnusable,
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
        // ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION
        1290 | 1792 => Failure::ReadOnly,
        // ER_QUERY_INTERRUPTED: a restart or a KILL QUERY stopped the statement, which may have
        // committed first
        1317 => Failure::Interrupted,
        // ER_SERVER_SHUTDOWN: can arrive after the statement committed
        1053 => Failure::ServerShutdown,
        // ER_CON_COUNT_ERROR, ER_LOCK_WAIT_TIMEOUT, ER_LOCK_DEADLOCK,
        // ER_TOO_MANY_USER_CONNECTIONS, ER_USER_LIMIT_REACHED (an account's
        // MAX_USER_CONNECTIONS), and MariaDB's ER_STATEMENT_TIMEOUT: the statement was stopped
        // before it took effect
        1040 | 1205 | 1213 | 1203 | 1226 | 1969 => Failure::Busy,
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
        Error::Io(IoError::Io(e)) => Failure::Network(io_error_name(e)),
        Error::Driver(mysql_async::DriverError::NoClientSslFlagFromServer) => Failure::Tls,
        Error::Driver(mysql_async::DriverError::ConnectionClosed) => {
            Failure::Network("ConnectionClosed")
        }
        // A MySQL 8 server answers a login for an account that doesn't exist, or doesn't fit the
        // client's host, with a switch to this plugin, so it can't be told from a refusal.
        Error::Driver(mysql_async::DriverError::UnknownAuthPlugin { name })
            if name == "sha256_password" =>
        {
            Failure::AuthRejected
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

    fn acct(user: &str, host: &str) -> Account {
        Account {
            user: user.to_owned(),
            host: host.to_owned(),
        }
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
        let account = acct("a'b", "10.%");
        assert_eq!(
            alter_user_sql(&account, "p\\w'd", &Flavor::MySql, &[]).as_deref(),
            Some("ALTER USER 'a''b'@'10.%' IDENTIFIED BY 'p\\\\w''d'")
        );
        assert_eq!(alter_user_sql(&account, "x\0", &Flavor::MySql, &[]), None);
    }

    #[test]
    fn an_injection_attempt_stays_inside_the_literal() {
        let account = acct("x' IDENTIFIED BY 'y'; DROP USER 'z", "%");
        let sql = alter_user_sql(&account, "pw", &Flavor::MySql, &[]).unwrap();
        assert_eq!(
            sql,
            "ALTER USER 'x'' IDENTIFIED BY ''y''; DROP USER ''z'@'%' IDENTIFIED BY 'pw'"
        );
    }

    #[test]
    fn mysql_8_discards_the_retained_old_password_in_its_own_statement() {
        let account = acct("a'p", "%");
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
        let account = acct("app", "%");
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
        assert_eq!(Account::parse("app", &t).unwrap(), acct("app", "%"));
        assert_eq!(
            Account::parse("app@10.0.0.%", &t).unwrap(),
            acct("app", "10.0.0.%")
        );
        assert_eq!(Account::parse("a@b@host", &t).unwrap(), acct("a@b", "host"));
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
        assert!(LIST_SESSIONS_SQL.contains("user = CAST(? AS BINARY)"));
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
        assert_eq!(failure_from_error_code(1226), Failure::Busy);
        assert_eq!(failure_from_error_code(1792), Failure::ReadOnly);
        assert_eq!(failure_from_error_code(1317), Failure::Interrupted);
        assert_eq!(failure_from_error_code(1129), Failure::HostBlocked);
        assert_eq!(failure_from_error_code(1130), Failure::HostNotAllowed);
        for code in [1862, 1820, 3118, 3955, 4150, 4151] {
            assert_eq!(failure_from_error_code(code), Failure::AccountUnusable);
        }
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

    fn parsed(identity: &str) -> Result<(String, String), String> {
        let c = creds();
        let t = Target::resolve(&c).unwrap();
        Account::parse(identity, &t)
            .map(|a| (a.user, a.host))
            .map_err(|e| e.detail.as_str().to_owned())
    }

    #[test]
    fn quoted_notation_is_read_not_quoted_again() {
        let ok = |u: &str, h: &str| Ok((u.to_owned(), h.to_owned()));
        assert_eq!(parsed("'app'@'%'"), ok("app", "%"));
        assert_eq!(parsed("`app`@`10.%`"), ok("app", "10.%"));
        assert_eq!(parsed("\"app\"@\"h\""), ok("app", "h"));
        assert_eq!(parsed("'app'"), ok("app", "%"));
        assert_eq!(parsed("app@'10.%'"), ok("app", "10.%"));
        assert_eq!(parsed("'app'@10.%"), ok("app", "10.%"));
        assert_eq!(parsed("'a@b'@'host'"), ok("a@b", "host"));
        assert_eq!(parsed("'it''s'@'%'"), ok("it's", "%"));
        assert_eq!(parsed("svc@corp@%"), ok("svc@corp", "%"));
        assert_eq!(parsed("o'brien"), ok("o'brien", "%"));
        for bad in [
            "'app",
            "'app'x",
            "'app'@",
            "'app'@'h",
            "'app'@'h'x",
            "''@'%'",
        ] {
            assert_eq!(
                parsed(bad),
                Err("error kind: InvalidAccountIdentity".to_owned()),
                "{bad}"
            );
        }
    }

    #[test]
    fn padded_names_cannot_reach_the_admin_account() {
        // MySQL compares account names with PAD SPACE, so these all name `rotator` or an
        // account no one meant.
        for padded in [
            "rotator ",
            "rotator @%",
            "'rotator '@'%'",
            "rotator\t@%",
            "rotator\n",
            " rotator",
            "app@% ",
            "app@ %",
        ] {
            assert_eq!(
                parsed(padded),
                Err("error kind: InvalidAccountIdentity".to_owned()),
                "{padded:?}"
            );
        }
        assert_eq!(
            parsed("'rotator'@'%'"),
            Err("error kind: AdminAccountNotRotatable".to_owned())
        );
        // user names are case sensitive for accounts
        assert!(parsed("ROTATOR").is_ok());
    }

    #[test]
    fn the_matched_account_must_be_the_rotated_one() {
        let app = acct("app", "10.%");
        assert!(app.is_matched_by("app@10.%"));
        assert!(app.is_matched_by("app@10.%"));
        assert!(!app.is_matched_by("app@%"));
        assert!(!app.is_matched_by("App@10.%"));
        assert!(acct("a@b", "H").is_matched_by("a@b@h"));
    }

    #[test]
    fn sessions_belong_to_the_most_specific_account() {
        let hosts = |l: &[&str]| l.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>();
        let wild = acct("app", "%");
        let all = hosts(&["%", "172.17.0.1", "10.%"]);
        assert!(wild.owns_session(&all, "192.168.1.5:5000"));
        assert!(!wild.owns_session(&all, "172.17.0.1:41000"));
        assert!(!wild.owns_session(&all, "10.1.2.3:41000"));
        assert!(acct("app", "10.%").owns_session(&all, "10.1.2.3:41000"));
        assert!(acct("app", "172.17.0.1").owns_session(&all, "172.17.0.1:41000"));
        assert!(!acct("app", "10.%").owns_session(&all, "172.17.0.1:41000"));
        assert!(wild.owns_session(&hosts(&["%"]), "::1:3306"));
        assert!(acct("app", "LOCALHOST").owns_session(&hosts(&["LOCALHOST"]), "localhost"));
        assert_eq!(strip_port("fe80::1:5000"), "fe80::1");
        assert_eq!(strip_port("localhost"), "localhost");
        assert!(host_matches("10.0.0._", "10.0.0.7"));
        assert!(!host_matches("10.0.0._", "10.0.0.77"));
        assert!(host_matches("%", ""));
        assert!(host_matches("%.example.com", "DB.Example.com"));
        assert!(host_matches("10.%.%.7", "10.1.2.7"));
        assert!(!host_matches("10.%.%.7", "10.1.2.8"));
    }

    #[test]
    fn a_host_pattern_of_many_wildcards_is_matched_in_bounded_time() {
        let pattern = format!("{}x", "%a".repeat(5_000));
        let host = "a".repeat(5_000);
        assert!(!host_matches(&pattern, &host));
        assert!(host_matches(&"%".repeat(100_000), &host));
    }

    #[test]
    fn a_grant_scan_finds_process_and_roles() {
        let g = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            scan_grants(&g(&["GRANT CREATE USER, PROCESS ON *.* TO `a`@`%`"])),
            (true, vec![])
        );
        assert!(
            scan_grants(&g(&[
                "GRANT ALL PRIVILEGES ON *.* TO `a`@`%` WITH GRANT OPTION"
            ]))
            .0
        );
        // PROCESS on one database, or only the name of the privilege in a database, is not it
        assert!(!scan_grants(&g(&["GRANT PROCESS ON `x`.* TO `a`@`%`"])).0);
        assert!(!scan_grants(&g(&["GRANT CREATE USER ON *.* TO `a`@`%`"])).0);
        assert_eq!(
            scan_grants(&g(&[
                "GRANT USAGE ON *.* TO `a`@`%`",
                "GRANT `r`@`%` TO `a`@`%`"
            ])),
            (false, vec!["`r`@`%`".to_owned()])
        );
    }

    #[test]
    fn a_granted_role_counts_only_while_it_is_active() {
        let granted = || vec!["`r`@`%`".to_owned(), "`s`@`%`".to_owned()];
        assert_eq!(
            active_roles(granted(), "`s`@`%`"),
            vec!["`s`@`%`".to_owned()]
        );
        assert_eq!(active_roles(granted(), "`r`@`%`,`s`@`%`"), granted());
        assert!(active_roles(granted(), "NONE").is_empty());
        assert!(active_roles(granted(), "").is_empty());
        // MariaDB prints the role quoted in grants and bare in CURRENT_ROLE()
        assert_eq!(
            active_roles(vec!["`admin`".to_owned()], "admin"),
            vec!["`admin`".to_owned()]
        );
    }

    #[test]
    fn a_mariadb_policy_refusal_is_not_a_missing_account() {
        let refused = Error::Server(mysql_async::ServerError {
            code: 1396,
            message: String::new(),
            state: "HY000".into(),
        });
        assert_eq!(
            write_failure(&refused, &Flavor::MariaDb),
            Failure::PasswordPolicy
        );
        assert_eq!(
            write_failure(&refused, &Flavor::MySql),
            Failure::AccountMissingOrRejected
        );
    }

    #[test]
    fn a_refused_account_read_names_the_missing_select() {
        let refused = Error::Server(mysql_async::ServerError {
            code: 1142,
            message: String::new(),
            state: "42000".into(),
        });
        assert_eq!(
            account_read_failure(&refused),
            unsupported("AdminCannotReadAccounts")
        );
        assert_eq!(mysql_failure(&refused), Failure::PermissionDenied);
    }

    #[tokio::test]
    async fn a_contained_panic_is_caught_and_leaves_the_hook_armed_for_other_tasks() {
        let task = tokio::spawn(Contained::new(async {
            assert!(POLLING_CONTAINED.get());
            panic!("contained");
        }));
        assert!(task.await.expect_err("panicked").is_panic());
        assert!(!POLLING_CONTAINED.get());

        let ok = tokio::spawn(Contained::new(async { POLLING_CONTAINED.get() }));
        assert!(ok.await.expect("no panic"));
        assert!(!POLLING_CONTAINED.get());
    }

    #[test]
    fn the_sha256_auth_switch_is_a_refused_login() {
        let switch = |name: &str| {
            Error::Driver(mysql_async::DriverError::UnknownAuthPlugin { name: name.into() })
        };
        assert_eq!(
            mysql_failure(&switch("sha256_password")),
            Failure::AuthRejected
        );
        assert_ne!(mysql_failure(&switch("other")), Failure::AuthRejected);
    }
}
