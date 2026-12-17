//! Drives [`DatabaseIntegration`] against a real server named by `BWAC_DB_LIVE_*` variables:
//!
//! ```text
//! BWAC_DB_LIVE_ENGINE=postgres|mysql    BWAC_DB_LIVE_HOST=127.0.0.1    BWAC_DB_LIVE_PORT=5432
//! BWAC_DB_LIVE_ADMIN_USER=…             BWAC_DB_LIVE_ADMIN_PASSWORD=…
//! BWAC_DB_LIVE_CA=/path/to/ca.pem       BWAC_DB_LIVE_DATABASE=…   (optional)
//!   cargo test -p bitwarden-access-connector --lib database::live_tests -- --ignored \
//!   --test-threads=1
//! ```
//!
//! The admin needs rights to create and drop roles. The tests create and drop accounts named
//! `bwac_live_*`, so point them at a disposable server.

use bitwarden_pam::RotationFailureCode;
use chrono::Utc;
use tracing_subscriber::prelude::*;
use uuid::Uuid;

use super::{
    DatabaseIntegration,
    mysql::MySqlDriver,
    postgres::PostgresDriver,
    settings::{Engine, Target},
};
use crate::{
    error::Retry,
    integrations::{Integration as _, RotateContext, TargetEffect},
    resolver::{ResolvedCredentials, env::*},
};

const ACCOUNT: &str = "bwac_live_app";
/// Holds quotes, backslashes, `$`, `%` and non-ASCII text, which is what a generated password
/// with symbols looks like to a quoting function.
const AWKWARD_PASSWORD: &str = "Aa1!'\"\\\\$%;--é漢 /*x*/";

struct Live {
    engine: Engine,
    vars: Vec<(&'static str, String)>,
}

impl Live {
    fn from_env() -> Self {
        let var = |n: &str| std::env::var(format!("BWAC_DB_LIVE_{n}")).ok();
        let engine = var("ENGINE").expect("BWAC_DB_LIVE_ENGINE");
        let mut vars = vec![
            (DB_ENGINE_SUFFIX, engine.clone()),
            (DB_HOST_SUFFIX, var("HOST").unwrap_or("127.0.0.1".into())),
            (DB_ADMIN_USER_SUFFIX, var("ADMIN_USER").expect("ADMIN_USER")),
            (
                DB_ADMIN_PASSWORD_SUFFIX,
                var("ADMIN_PASSWORD").expect("ADMIN_PASSWORD"),
            ),
        ];
        for (suffix, name) in [
            (DB_PORT_SUFFIX, "PORT"),
            (DB_NAME_SUFFIX, "DATABASE"),
            (CA_CERTIFICATE_SUFFIX, "CA"),
            (DB_TLS_SUFFIX, "TLS"),
        ] {
            if let Some(value) = var(name) {
                vars.push((suffix, value));
            }
        }
        let engine = match engine.as_str() {
            "postgres" => Engine::Postgres,
            _ => Engine::MySql,
        };
        Self { engine, vars }
    }

    fn with(&self, suffix: &'static str, value: &str) -> Vec<(&'static str, String)> {
        let mut vars: Vec<_> = self
            .vars
            .iter()
            .filter(|(k, _)| *k != suffix)
            // A CA beside a plaintext connection is refused as contradictory.
            .filter(|(k, _)| {
                !(suffix == DB_TLS_SUFFIX && value == "disabled" && *k == CA_CERTIFICATE_SUFFIX)
            })
            .cloned()
            .collect();
        vars.push((suffix, value.to_string()));
        vars
    }

    fn creds(vars: &[(&'static str, String)]) -> ResolvedCredentials {
        let mut creds = ResolvedCredentials::new();
        for (k, v) in vars {
            creds.insert(k.to_string(), v.clone());
        }
        creds
    }

    fn ctx(&self, vars: &[(&'static str, String)], account: &str, password: &str) -> RotateContext {
        RotateContext::new(
            Uuid::new_v4(),
            account.to_string(),
            password.to_string(),
            Self::creds(vars),
            Utc::now(),
        )
    }

    /// An admin session over plaintext, so test setup works on a server without TLS and stays
    /// out of the code under test.
    async fn postgres_admin(&self) -> tokio_postgres::Client {
        let creds = Self::creds(&self.with(DB_TLS_SUFFIX, "disabled"));
        let target = Target::resolve(&creds).unwrap();
        PostgresDriver::connect(&target, target.admin_user, target.admin_password)
            .await
            .expect("admin connects")
    }

    /// Runs `sql` as the admin over plaintext, like [`Self::postgres_admin`].
    async fn admin_sql(&self, sql: &str) {
        let creds = Self::creds(&self.with(DB_TLS_SUFFIX, "disabled"));
        let target = Target::resolve(&creds).unwrap();
        match self.engine {
            Engine::Postgres => {
                self.postgres_admin()
                    .await
                    .batch_execute(sql)
                    .await
                    .expect(sql);
            }
            Engine::MySql => {
                use mysql_async::prelude::Queryable as _;
                let mut conn =
                    MySqlDriver::connect(&target, target.admin_user, target.admin_password, true)
                        .await
                        .expect("admin connects");
                conn.query_drop(sql).await.expect(sql);
            }
        }
    }

    async fn create_account(&self, name: &str) {
        self.drop_account(name).await;
        match self.engine {
            Engine::Postgres => {
                self.admin_sql(&format!(
                    "CREATE ROLE \"{name}\" LOGIN PASSWORD 'Initial-pw-1!'"
                ))
                .await
            }
            Engine::MySql => {
                self.admin_sql(&format!(
                    "CREATE USER '{name}'@'%' IDENTIFIED BY 'Initial-pw-1!'"
                ))
                .await
            }
        }
    }

    async fn drop_account(&self, name: &str) {
        match self.engine {
            Engine::Postgres => {
                self.admin_sql(&format!("DROP ROLE IF EXISTS \"{name}\""))
                    .await
            }
            Engine::MySql => {
                self.admin_sql(&format!("DROP USER IF EXISTS '{name}'@'%'"))
                    .await
            }
        }
    }
}

/// An open session of the rotated account, to watch `terminate_sessions` end it.
enum Session {
    Postgres(tokio_postgres::Client),
    MySql(mysql_async::Conn),
}

impl Session {
    async fn open(live: &Live, password: &str) -> Self {
        let creds = Live::creds(&live.vars);
        let target = Target::resolve(&creds).unwrap();
        match live.engine {
            Engine::Postgres => Self::Postgres(
                PostgresDriver::connect(&target, ACCOUNT, password)
                    .await
                    .expect("session opens"),
            ),
            Engine::MySql => Self::MySql(
                MySqlDriver::connect(&target, ACCOUNT, password, false)
                    .await
                    .expect("session opens"),
            ),
        }
    }

    /// A MySQL or MariaDB session as `user`.
    async fn open_as(live: &Live, user: &str, password: &str) -> Self {
        let creds = Live::creds(&live.vars);
        let target = Target::resolve(&creds).unwrap();
        Self::MySql(
            MySqlDriver::connect(&target, user, password, false)
                .await
                .expect("session opens"),
        )
    }

    async fn is_alive(&mut self) -> bool {
        match self {
            Self::Postgres(client) => client.simple_query("SELECT 1").await.is_ok(),
            Self::MySql(conn) => {
                use mysql_async::prelude::Queryable as _;
                conn.query_drop("SELECT 1").await.is_ok()
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs a live database"]
async fn rotate_verify_and_terminate() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    let integration = DatabaseIntegration::new();

    let first = live.ctx(&live.vars, ACCOUNT, AWKWARD_PASSWORD);
    integration.rotate(&first).await.expect("rotate");
    integration
        .verify(&first)
        .await
        .expect("verify the new password");

    let old_login = live.ctx(&live.vars, ACCOUNT, "Initial-pw-1!");
    let err = integration
        .verify(&old_login)
        .await
        .expect_err("old password is dead");
    assert_eq!(err.detail.as_str(), "error kind: LoginRejected");
    assert_eq!(err.effect, TargetEffect::Applied);

    let mut session = Session::open(&live, AWKWARD_PASSWORD).await;
    assert!(session.is_alive().await);
    integration
        .terminate_sessions(&first)
        .await
        .expect("terminate");
    assert!(
        !session.is_alive().await,
        "the account's session must be gone"
    );
    integration
        .verify(&first)
        .await
        .expect("the account itself still works");

    let second = live.ctx(&live.vars, ACCOUNT, "Plain-second-1!");
    integration.rotate(&second).await.expect("rotate again");
    integration.verify(&second).await.expect("verify again");
    assert!(integration.verify(&first).await.is_err());

    live.drop_account(ACCOUNT).await;
}

#[tokio::test]
#[ignore = "needs a live database"]
async fn hostile_identities_change_nothing_else() {
    let live = Live::from_env();
    let victim = "bwac_live_victim";
    live.create_account(victim).await;
    let integration = DatabaseIntegration::new();

    let hostile = match live.engine {
        Engine::Postgres => format!("x\"; ALTER ROLE \"{victim}\" PASSWORD 'pwned"),
        Engine::MySql => format!("x'@'%' IDENTIFIED BY 'pwned'; ALTER USER '{victim}"),
    };
    let ctx = live.ctx(&live.vars, &hostile, "Plain-new-pw-1!");
    let err = integration.rotate(&ctx).await.expect_err("no such account");
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_eq!(err.retry, Retry::Permanent);

    let check = live.ctx(&live.vars, victim, "pwned");
    assert!(
        integration.verify(&check).await.is_err(),
        "the victim must keep its password"
    );
    let check = live.ctx(&live.vars, victim, "Initial-pw-1!");
    integration
        .verify(&check)
        .await
        .expect("the victim must keep its password");
    live.drop_account(victim).await;
}

fn assert_no_secrets(err: &crate::integrations::IntegrationError, live: &Live) {
    let text = format!("{err} {err:?}");
    let host = live
        .vars
        .iter()
        .find(|(k, _)| *k == DB_HOST_SUFFIX)
        .unwrap()
        .1
        .clone();
    for secret in [
        "AdminPw1",
        "not-the-password",
        "Plain-new-pw-1!",
        "Initial-pw-1!",
        ACCOUNT,
        "bwac_live_nobody",
        &host,
    ] {
        assert!(!text.contains(secret), "{secret} leaked into {text}");
    }
}

#[tokio::test]
#[ignore = "needs a live database"]
async fn failures_are_classified() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    let integration = DatabaseIntegration::new();

    let missing = live.ctx(&live.vars, "bwac_live_nobody", "Plain-new-pw-1!");
    let err = integration
        .rotate(&missing)
        .await
        .expect_err("missing account");
    let expected = match live.engine {
        Engine::Postgres => "error kind: AccountNotFound",
        Engine::MySql => "error kind: AccountMissingOrPasswordRejected",
    };
    assert_eq!(err.detail.as_str(), expected);
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_no_secrets(&err, &live);

    let wrong_admin = live.with(DB_ADMIN_PASSWORD_SUFFIX, "not-the-password");
    let err = integration
        .rotate(&live.ctx(&wrong_admin, ACCOUNT, "Plain-new-pw-1!"))
        .await
        .expect_err("bad admin password");
    assert_eq!(err.detail.as_str(), "error kind: AdminAuthenticationFailed");
    assert_no_secrets(&err, &live);
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_eq!(err.retry, Retry::Permanent);

    let admin_user = live
        .vars
        .iter()
        .find(|(k, _)| *k == DB_ADMIN_USER_SUFFIX)
        .unwrap()
        .1
        .clone();
    let err = integration
        .rotate(&live.ctx(&live.vars, &admin_user, "Plain-new-pw-1!"))
        .await
        .expect_err("the admin must not be rotated");
    assert_eq!(err.detail.as_str(), "error kind: AdminAccountNotRotatable");

    let closed = live.with(DB_PORT_SUFFIX, "1");
    let err = integration
        .rotate(&live.ctx(&closed, ACCOUNT, "Plain-new-pw-1!"))
        .await
        .expect_err("nothing listens there");
    assert_eq!(err.retry, Retry::Transient);
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_eq!(err.detail.as_str(), "error kind: ConnectionRefused");
    assert_no_secrets(&err, &live);

    live.drop_account(ACCOUNT).await;
}

#[tokio::test]
#[ignore = "needs a live database with a CA the platform does not trust"]
async fn an_untrusted_certificate_is_refused_and_plaintext_needs_the_opt_out() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    let integration = DatabaseIntegration::new();

    let no_ca: Vec<_> = live
        .vars
        .iter()
        .filter(|(k, _)| *k != CA_CERTIFICATE_SUFFIX)
        .cloned()
        .collect();
    let err = integration
        .rotate(&live.ctx(&no_ca, ACCOUNT, "Plain-new-pw-1!"))
        .await
        .expect_err("a private CA must not be trusted by default");
    assert_eq!(err.detail.as_str(), "error kind: TlsHandshakeFailed");
    assert_eq!(err.retry, Retry::Permanent);
    assert_eq!(err.effect, TargetEffect::NotApplied);

    let by_ip = live.with(DB_HOST_SUFFIX, "localhost");
    // The certificate names `localhost` and `127.0.0.1`, so either host verifies.
    integration
        .rotate(&live.ctx(&by_ip, ACCOUNT, "Plain-new-pw-1!"))
        .await
        .expect("a matching host name verifies");

    let plain = live.with(DB_TLS_SUFFIX, "disabled");
    integration
        .rotate(&live.ctx(&plain, ACCOUNT, "Plain-new-pw-2!"))
        .await
        .expect("the explicit opt-out connects without TLS");
    live.drop_account(ACCOUNT).await;
}

#[tokio::test]
#[ignore = "needs a server with a password policy: PostgreSQL passwordcheck, or a MySQL or MariaDB plugin"]
async fn a_weak_password_is_a_policy_rejection() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    // `passwordcheck` sees only the verifier, from which it can tell just whether the password is
    // the role name.
    let weak = match live.engine {
        Engine::Postgres => ACCOUNT,
        Engine::MySql => "abc",
    };
    let err = DatabaseIntegration::new()
        .rotate(&live.ctx(&live.vars, ACCOUNT, weak))
        .await
        .expect_err("policy rejects it");
    assert_eq!(err.detail.as_str(), "error kind: PasswordPolicyRejected");
    assert_eq!(err.code, RotationFailureCode::TargetRejected);
    assert_eq!(err.retry, Retry::Permanent);
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_no_secrets(&err, &live);
    live.drop_account(ACCOUNT).await;
}

/// A write blocked behind another session's lock is cancelled by the server before the client's
/// time limit, so it is reported as a busy server with the target unchanged, and it can't land
/// once the lock goes.
#[tokio::test]
#[ignore = "needs a live database; takes as long as the server-side statement limit"]
async fn a_blocked_write_is_cancelled_on_the_server_and_never_lands() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    let integration = DatabaseIntegration::new();
    let creds = Live::creds(&live.vars);
    let target = Target::resolve(&creds).unwrap();

    // The blocker is a second admin session holding a lock the password statement needs.
    enum Blocker {
        Postgres(tokio_postgres::Client),
        MySql(mysql_async::Conn),
    }
    let mut blocker = match live.engine {
        Engine::Postgres => {
            let client = PostgresDriver::connect(&target, target.admin_user, target.admin_password)
                .await
                .unwrap();
            client
                .batch_execute(&format!(
                    "BEGIN; ALTER ROLE \"{ACCOUNT}\" WITH PASSWORD 'held-by-blocker'"
                ))
                .await
                .unwrap();
            Blocker::Postgres(client)
        }
        Engine::MySql => {
            use mysql_async::prelude::Queryable as _;
            let mut conn =
                MySqlDriver::connect(&target, target.admin_user, target.admin_password, true)
                    .await
                    .unwrap();
            conn.query_drop("FLUSH TABLES WITH READ LOCK")
                .await
                .unwrap();
            Blocker::MySql(conn)
        }
    };

    let ctx = live.ctx(&live.vars, ACCOUNT, "Queued-pw-1!");
    let started = std::time::Instant::now();
    let err = integration
        .rotate(&ctx)
        .await
        .expect_err("the write is blocked");
    assert!(started.elapsed() < super::TIMEOUTS.operation);
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_eq!(err.retry, Retry::Transient);
    assert_eq!(err.code, RotationFailureCode::TargetUnreachable);
    assert_eq!(err.detail.as_str(), "error kind: ServerBusy");
    assert!(!unanswered(&ctx));

    match &mut blocker {
        Blocker::Postgres(client) => client.batch_execute("ROLLBACK").await.unwrap(),
        Blocker::MySql(conn) => {
            use mysql_async::prelude::Queryable as _;
            conn.query_drop("UNLOCK TABLES").await.unwrap();
        }
    }
    drop(blocker);
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let new_password = integration.verify(&ctx).await.expect_err("never landed");
    assert_eq!(new_password.code, RotationFailureCode::VerificationFailed);
    let old = live.ctx(&live.vars, ACCOUNT, "Initial-pw-1!");
    integration
        .verify(&old)
        .await
        .expect("the old password still works");

    live.drop_account(ACCOUNT).await;
}

fn unanswered(ctx: &RotateContext) -> bool {
    ctx.write_unanswered
        .load(std::sync::atomic::Ordering::SeqCst)
}

/// A login with the account's correct password can still be refused, which is why a refused login
/// after an unanswered write leaves the effect unknown instead of proving the write didn't land.
#[tokio::test]
#[ignore = "needs a live database"]
async fn a_correct_password_can_still_be_refused() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    match live.engine {
        Engine::Postgres => {
            live.admin_sql(&format!("ALTER ROLE \"{ACCOUNT}\" NOLOGIN"))
                .await
        }
        Engine::MySql => {
            live.admin_sql(&format!("ALTER USER '{ACCOUNT}'@'%' REQUIRE X509"))
                .await
        }
    }
    let ctx = live.ctx(&live.vars, ACCOUNT, "Initial-pw-1!");
    let err = DatabaseIntegration::new()
        .verify(&ctx)
        .await
        .expect_err("refused despite the right password");
    assert_eq!(err.code, RotationFailureCode::VerificationFailed);

    live.drop_account(ACCOUNT).await;
}

#[tokio::test]
#[ignore = "needs a live database that does not offer TLS"]
async fn a_server_without_tls_is_refused_unless_opted_out() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    let integration = DatabaseIntegration::new();

    let err = integration
        .rotate(&live.ctx(&live.vars, ACCOUNT, "Plain-new-pw-1!"))
        .await
        .expect_err("TLS is required by default");
    assert_eq!(err.detail.as_str(), "error kind: TlsHandshakeFailed");
    assert_eq!(err.retry, Retry::Permanent);
    assert_eq!(err.effect, TargetEffect::NotApplied);

    let plain = live.with(DB_TLS_SUFFIX, "disabled");
    integration
        .rotate(&live.ctx(&plain, ACCOUNT, "Plain-new-pw-1!"))
        .await
        .expect("the explicit opt-out connects without TLS");
    integration
        .verify(&live.ctx(&plain, ACCOUNT, "Plain-new-pw-1!"))
        .await
        .expect("and verifies without TLS");
    live.drop_account(ACCOUNT).await;
}

/// A server certificate that names no host fails host name verification even though its chain
/// is trusted through `CA_CERTIFICATE`, as MySQL's auto-generated certificate does.
#[tokio::test]
#[ignore = "needs a server whose certificate has no subject alternative names, trusted by BWAC_DB_LIVE_CA"]
async fn a_certificate_without_a_san_fails_host_verification() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    let integration = DatabaseIntegration::new();

    let err = integration
        .rotate(&live.ctx(&live.vars, ACCOUNT, "Plain-new-pw-1!"))
        .await
        .expect_err("the host name can't be verified");
    assert_eq!(err.detail.as_str(), "error kind: TlsHandshakeFailed");
    assert_eq!(err.code, RotationFailureCode::TargetUnreachable);
    assert_eq!(err.retry, Retry::Permanent);
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_no_secrets(&err, &live);
    let text = format!("{err} {err:?}");
    for server_text in ["Auto_Generated", "MySQL_Server", "certificate", "SAN"] {
        assert!(!text.contains(server_text), "{server_text} in {text}");
    }
    live.drop_account(ACCOUNT).await;
}

static CAPTURED_LOGS: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

struct CaptureWriter;

impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        CAPTURED_LOGS.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every step and a failing one run with trace-level logging from this crate and its database
/// clients, and the output must hold no password. Logs of the `log` crate are bridged too.
#[tokio::test]
#[ignore = "needs a live database"]
async fn trace_logs_hold_no_secrets() {
    // The connector's own filter, asked for everything.
    // SAFETY: the test runs before anything reads the environment on another thread.
    unsafe { std::env::set_var("RUST_LOG", "trace") };
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(|| CaptureWriter)
                .with_filter(crate::logging::env_filter()),
        )
        .try_init()
        .expect("no other subscriber is installed");
    // A clean PostgreSQL run over TLS logs nothing at all once the clients are capped, so the
    // capture is proven live with probes rather than by being non-empty.
    tracing::trace!("tracing capture probe");
    log::logger().log(
        &log::Record::builder()
            .target(module_path!())
            .level(log::Level::Trace)
            .args(format_args!("log bridge capture probe"))
            .build(),
    );

    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    let integration = DatabaseIntegration::new();
    let new_password = "Trace-new-pw-1!";
    let admin_password = live
        .vars
        .iter()
        .find(|(k, _)| *k == DB_ADMIN_PASSWORD_SUFFIX)
        .unwrap()
        .1
        .clone();

    let ctx = live.ctx(&live.vars, ACCOUNT, new_password);
    integration.rotate(&ctx).await.expect("rotate");
    integration.verify(&ctx).await.expect("verify");
    let mut session = Session::open(&live, new_password).await;
    integration
        .terminate_sessions(&ctx)
        .await
        .expect("terminate");
    assert!(!session.is_alive().await);
    let wrong_admin = live.with(DB_ADMIN_PASSWORD_SUFFIX, "not-the-password");
    integration
        .rotate(&live.ctx(&wrong_admin, ACCOUNT, "Rejected-pw-1!"))
        .await
        .expect_err("bad admin password");
    integration
        .verify(&live.ctx(&live.vars, ACCOUNT, "Initial-pw-1!"))
        .await
        .expect_err("old password is dead");
    live.drop_account(ACCOUNT).await;

    let logs = String::from_utf8(CAPTURED_LOGS.lock().unwrap().clone()).expect("utf-8 logs");
    println!("captured {} bytes of trace logs", logs.len());
    assert!(logs.contains("tracing capture probe"), "{logs}");
    assert!(logs.contains("log bridge capture probe"), "{logs}");
    for secret in [
        new_password,
        admin_password.as_str(),
        "not-the-password",
        "Rejected-pw-1!",
        "Initial-pw-1!",
    ] {
        assert!(!logs.contains(secret), "{secret} leaked into the logs");
    }
}

/// The first column of every row `sql` returns, with NULL as an empty string.
async fn postgres_column(client: &tokio_postgres::Client, sql: &str) -> Vec<String> {
    client
        .simple_query(sql)
        .await
        .expect(sql)
        .into_iter()
        .filter_map(|message| match message {
            tokio_postgres::SimpleQueryMessage::Row(row) => {
                Some(row.get(0).unwrap_or_default().to_string())
            }
            _ => None,
        })
        .collect()
}

async fn stored_secret(live: &Live, role: &str) -> String {
    let admin = live.postgres_admin().await;
    postgres_column(
        &admin,
        &format!("SELECT rolpassword FROM pg_authid WHERE rolname = '{role}'"),
    )
    .await
    .pop()
    .expect("the role exists")
}

/// The role ends up with a SCRAM-SHA-256 verifier that logs in with the new password, whatever
/// `password_encryption` and `pg_hba.conf` say, and passwords shaped like a stored hash are
/// hashed like any other instead of being stored as one.
#[tokio::test]
#[ignore = "needs a live PostgreSQL server whose admin may read pg_authid"]
async fn postgres_stores_a_scram_verifier_of_the_new_password() {
    let live = Live::from_env();
    assert_eq!(live.engine, Engine::Postgres);
    live.create_account(ACCOUNT).await;
    let integration = DatabaseIntegration::new();
    let admin = live.postgres_admin().await;
    let iterations = postgres_column(
        &admin,
        "SELECT coalesce(current_setting('scram_iterations', true), '4096')",
    )
    .await
    .pop()
    .unwrap();

    let mut previous = "Initial-pw-1!".to_string();
    for password in [
        AWKWARD_PASSWORD.to_string(),
        format!("md5{}", "0123456789abcdef".repeat(2)),
        "SCRAM-SHA-256$4096:c2FsdHNhbHRzYWx0c2FsdA==$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=:\
         MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
            .to_string(),
        // SASLprep maps the soft hyphen to nothing and the no-break space to a space, as the
        // client does when it logs in.
        "Soft\u{AD}hyphen\u{A0}pw-1!".to_string(),
    ] {
        let ctx = live.ctx(&live.vars, ACCOUNT, &password);
        integration.rotate(&ctx).await.expect("rotate");
        let stored = stored_secret(&live, ACCOUNT).await;
        assert_ne!(stored, password);
        assert!(
            stored.starts_with(&format!("SCRAM-SHA-256${iterations}:")),
            "not a verifier"
        );
        integration
            .verify(&ctx)
            .await
            .expect("the new password logs in");
        let err = integration
            .verify(&live.ctx(&live.vars, ACCOUNT, &previous))
            .await
            .expect_err("the previous password is dead");
        assert_eq!(err.detail.as_str(), "error kind: LoginRejected");
        previous = password;
    }

    let before = stored_secret(&live, ACCOUNT).await;
    let err = integration
        .rotate(&live.ctx(&live.vars, ACCOUNT, ""))
        .await
        .expect_err("an empty password is refused");
    assert_eq!(err.detail.as_str(), "error kind: EmptyPassword");
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_eq!(stored_secret(&live, ACCOUNT).await, before);
    live.drop_account(ACCOUNT).await;
}

/// Neither a reset, a rejected reset nor one blocked in flight shows the new password in the
/// server log, `pg_stat_activity` or `pg_stat_statements`.
#[tokio::test]
#[ignore = "needs a live PostgreSQL superuser admin, with logging_collector=on, log_statement=all \
            and pg_stat_statements preloaded; takes as long as the server-side statement limit"]
async fn postgres_never_sees_the_new_password() {
    let live = Live::from_env();
    assert_eq!(live.engine, Engine::Postgres);
    live.create_account(ACCOUNT).await;
    let admin = live.postgres_admin().await;
    admin
        .batch_execute("CREATE EXTENSION IF NOT EXISTS pg_stat_statements")
        .await
        .unwrap();
    let integration = DatabaseIntegration::new();
    let (applied, rejected, in_flight) = ("Applied-pw-1!", "Rejected-pw-1!", "In-flight-pw-1!");

    let ctx = live.ctx(&live.vars, ACCOUNT, applied);
    integration.rotate(&ctx).await.expect("rotate");
    integration.verify(&ctx).await.expect("verify");
    let err = integration
        .rotate(&live.ctx(&live.vars, "bwac_live_nobody", rejected))
        .await
        .expect_err("no such role");
    assert_eq!(err.detail.as_str(), "error kind: AccountNotFound");

    let blocker = live.postgres_admin().await;
    blocker
        .batch_execute(&format!(
            "BEGIN; ALTER ROLE \"{ACCOUNT}\" WITH PASSWORD 'held-by-blocker'"
        ))
        .await
        .unwrap();
    let watch = async {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        postgres_column(
            &admin,
            "SELECT query FROM pg_stat_activity WHERE query LIKE 'ALTER ROLE%' \
             AND query NOT LIKE '%held-by-blocker%'",
        )
        .await
    };
    let blocked_ctx = live.ctx(&live.vars, ACCOUNT, in_flight);
    let (blocked, seen) = tokio::join!(integration.rotate(&blocked_ctx), watch);
    blocked.expect_err("blocked behind the lock");
    blocker.batch_execute("ROLLBACK").await.unwrap();
    assert!(!seen.is_empty(), "the blocked reset wasn't seen in flight");

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let statements = postgres_column(
        &admin,
        "SELECT query FROM pg_stat_statements WHERE query LIKE '%ALTER ROLE%'",
    )
    .await;
    assert!(!statements.is_empty(), "pg_stat_statements saw no reset");
    let logs = postgres_column(
        &admin,
        "SELECT pg_read_file(current_setting('log_directory') || '/' || name) FROM pg_ls_logdir()",
    )
    .await
    .concat();
    for text in seen.iter().chain(&statements).chain([&logs]) {
        for password in [applied, rejected, in_flight] {
            assert!(!text.contains(password), "the server saw a new password");
        }
    }
    assert!(logs.contains("SCRAM-SHA-256$"), "the log holds no reset");
    live.drop_account(ACCOUNT).await;
}

/// A hostile `search_path` on the admin role can't redirect the session termination: a schema
/// holding a lookalike `pg_stat_activity` view that points at a bystander is never consulted.
#[tokio::test]
#[ignore = "needs a live PostgreSQL superuser admin"]
async fn postgres_termination_ignores_the_admin_search_path() {
    const BYSTANDER: &str = "bwac_live_bystander";
    let live = Live::from_env();
    assert_eq!(live.engine, Engine::Postgres);
    let admin_user = live
        .vars
        .iter()
        .find(|(k, _)| *k == DB_ADMIN_USER_SUFFIX)
        .map(|(_, v)| v.clone())
        .unwrap();
    live.create_account(ACCOUNT).await;
    live.create_account(BYSTANDER).await;
    live.admin_sql(
        "DROP SCHEMA IF EXISTS bwac_live_evil CASCADE; CREATE SCHEMA bwac_live_evil; \
         GRANT USAGE ON SCHEMA bwac_live_evil TO PUBLIC; \
         CREATE VIEW bwac_live_evil.pg_stat_activity AS SELECT 'bwac_live_bystander'::name AS \
         usename, pid FROM pg_catalog.pg_stat_activity WHERE usename = 'bwac_live_app'",
    )
    .await;
    live.admin_sql(&format!(
        "ALTER ROLE \"{admin_user}\" SET search_path = bwac_live_evil, pg_catalog"
    ))
    .await;

    let integration = DatabaseIntegration::new();
    let ctx = live.ctx(&live.vars, ACCOUNT, "Initial-pw-1!");
    let mut target_session = Session::open(&live, "Initial-pw-1!").await;
    let creds = Live::creds(&live.vars);
    let target = Target::resolve(&creds).unwrap();
    let bystander = PostgresDriver::connect(&target, BYSTANDER, "Initial-pw-1!")
        .await
        .expect("bystander connects");
    let terminated = integration.terminate_sessions(&ctx).await;

    live.admin_sql(&format!("ALTER ROLE \"{admin_user}\" RESET search_path"))
        .await;
    live.admin_sql("DROP SCHEMA bwac_live_evil CASCADE").await;
    terminated.expect("terminate");
    assert!(!target_session.is_alive().await, "the target was not ended");
    assert!(
        bystander.simple_query("SELECT 1").await.is_ok(),
        "the bystander was ended"
    );
    live.drop_account(ACCOUNT).await;
    live.drop_account(BYSTANDER).await;
}

/// A rotated account that may not open the configured database has still proven its password.
#[tokio::test]
#[ignore = "needs a live database whose admin may create databases and grant on them"]
async fn an_account_that_cannot_open_the_database_still_verifies() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    let vars = match live.engine {
        Engine::Postgres => {
            live.admin_sql("DROP DATABASE IF EXISTS bwac_live_closed")
                .await;
            live.admin_sql("CREATE DATABASE bwac_live_closed").await;
            live.admin_sql("REVOKE CONNECT ON DATABASE bwac_live_closed FROM PUBLIC")
                .await;
            live.with(DB_NAME_SUFFIX, "bwac_live_closed")
        }
        Engine::MySql => {
            live.admin_sql("CREATE DATABASE IF NOT EXISTS bwac_live_closed")
                .await;
            live.with(DB_NAME_SUFFIX, "bwac_live_closed")
        }
    };
    let integration = DatabaseIntegration::new();
    // The admin owns the database on PostgreSQL and holds every privilege on MySQL, so only the
    // account is shut out.
    let ctx = live.ctx(&vars, ACCOUNT, "Plain-second-1!");
    let rotated = integration.rotate(&ctx).await;
    let verified = integration.verify(&ctx).await;
    live.drop_account(ACCOUNT).await;
    match live.engine {
        Engine::Postgres => {
            live.admin_sql("DROP DATABASE IF EXISTS bwac_live_closed")
                .await;
        }
        Engine::MySql => {
            live.admin_sql("DROP DATABASE IF EXISTS bwac_live_closed")
                .await
        }
    }
    rotated.expect("rotate");
    verified.expect("verify");
}

impl Live {
    /// The first column of every row `sql` returns, run as the admin over plaintext.
    async fn mysql_column(&self, sql: &str) -> Vec<String> {
        use mysql_async::prelude::Queryable as _;
        let creds = Self::creds(&self.with(DB_TLS_SUFFIX, "disabled"));
        let target = Target::resolve(&creds).unwrap();
        let mut conn =
            MySqlDriver::connect(&target, target.admin_user, target.admin_password, true)
                .await
                .expect("admin connects");
        conn.query(sql).await.expect(sql)
    }

    async fn is_mariadb(&self) -> bool {
        self.mysql_column("SELECT VERSION()")
            .await
            .first()
            .is_some_and(|v| v.to_ascii_lowercase().contains("mariadb"))
    }

    /// Whether `password` opens a session as `user`, over plaintext.
    async fn logs_in(&self, user: &str, password: &str) -> bool {
        let vars = self.with(DB_TLS_SUFFIX, "disabled");
        DatabaseIntegration::new()
            .verify(&self.ctx(&vars, user, password))
            .await
            .is_ok()
    }

    /// The login mechanisms of a MariaDB account, without the hashes.
    async fn mariadb_mechanisms(&self, user: &str, host: &str) -> String {
        self.mysql_column(&format!(
            "SELECT CONCAT_WS(',', JSON_VALUE(Priv, '$.plugin'), \
             JSON_VALUE(Priv, '$.auth_or[0].plugin'), JSON_VALUE(Priv, '$.auth_or[1].plugin'), \
             JSON_VALUE(Priv, '$.auth_or[2].plugin')) \
             FROM mysql.global_priv WHERE User = '{user}' AND Host = '{host}'"
        ))
        .await
        .remove(0)
    }
}

fn plaintext(live: &Live) -> Vec<(&'static str, String)> {
    live.with(DB_TLS_SUFFIX, "disabled")
}

/// Findings 5, 42, 45, 59 and 165: a MariaDB account keeps every way of logging in, an account
/// without a password is refused, and an ed25519 or parsec login no longer panics the client.
#[tokio::test]
#[ignore = "needs a live MariaDB 10.4 or later whose admin may create users"]
async fn mariadb_rotation_keeps_the_login_mechanisms() {
    let live = Live::from_env();
    if !live.is_mariadb().await {
        panic!("this test needs MariaDB");
    }
    live.admin_sql("INSTALL SONAME 'auth_ed25519'").await;
    let parsec = {
        use mysql_async::prelude::Queryable as _;
        let creds = Live::creds(&plaintext(&live));
        let target = Target::resolve(&creds).unwrap();
        let mut conn =
            MySqlDriver::connect(&target, target.admin_user, target.admin_password, true)
                .await
                .unwrap();
        conn.query_drop("INSTALL SONAME 'auth_parsec'")
            .await
            .is_ok()
    };
    let mut cases = vec![
        (
            "ed25519",
            "IDENTIFIED VIA ed25519 USING PASSWORD('Initial-pw-1!')",
            "ed25519",
        ),
        (
            "native",
            "IDENTIFIED VIA mysql_native_password USING PASSWORD('Initial-pw-1!')",
            "mysql_native_password",
        ),
        (
            "or_chain",
            "IDENTIFIED VIA unix_socket OR mysql_native_password USING PASSWORD('Initial-pw-1!') \
             OR ed25519 USING PASSWORD('Other-pw-1!')",
            "mysql_native_password,unix_socket,ed25519",
        ),
    ];
    if parsec {
        cases.push((
            "parsec",
            "IDENTIFIED VIA parsec USING PASSWORD('Initial-pw-1!')",
            "parsec",
        ));
    }
    let integration = DatabaseIntegration::new();
    for (name, identified, mechanisms) in cases {
        let user = format!("bwac_live_{name}");
        live.admin_sql(&format!("DROP USER IF EXISTS '{user}'@'%'"))
            .await;
        live.admin_sql(&format!("CREATE USER '{user}'@'%' {identified}"))
            .await;
        assert_eq!(live.mariadb_mechanisms(&user, "%").await, mechanisms);

        let ctx = live.ctx(&plaintext(&live), &user, AWKWARD_PASSWORD);
        integration
            .rotate(&ctx)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(
            live.mariadb_mechanisms(&user, "%").await,
            mechanisms,
            "{name} changed how it logs in"
        );
        // The login runs the ed25519 or parsec client code that used to panic.
        integration
            .verify(&ctx)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(
            !live.logs_in(&user, "Initial-pw-1!").await,
            "{name}: old password"
        );
        live.admin_sql(&format!("DROP USER '{user}'@'%'")).await;
    }

    for (name, create) in [
        ("sock", "IDENTIFIED VIA unix_socket"),
        ("socks", "IDENTIFIED VIA unix_socket OR unix_socket"),
    ] {
        let user = format!("bwac_live_{name}");
        live.admin_sql(&format!("DROP USER IF EXISTS '{user}'@'localhost'"))
            .await;
        live.admin_sql(&format!("CREATE USER '{user}'@'localhost' {create}"))
            .await;
        let before = live.mariadb_mechanisms(&user, "localhost").await;
        let ctx = live.ctx(
            &plaintext(&live),
            &format!("{user}@localhost"),
            "Plain-new-pw-1!",
        );
        let err = integration
            .rotate(&ctx)
            .await
            .expect_err("no password to set");
        assert_eq!(err.effect, TargetEffect::NotApplied, "{name}");
        assert_eq!(
            err.detail.as_str(),
            "error kind: AccountHasNoPassword",
            "{name}"
        );
        assert_eq!(live.mariadb_mechanisms(&user, "localhost").await, before);
        live.admin_sql(&format!("DROP USER '{user}'@'localhost'"))
            .await;
    }
}

/// Finding 47: the retained second password stops working.
#[tokio::test]
#[ignore = "needs a live MySQL 8.0.14 or later whose admin may create users"]
async fn mysql_rotation_discards_the_retained_old_password() {
    let live = Live::from_env();
    assert!(!live.is_mariadb().await, "this test needs MySQL");
    live.create_account(ACCOUNT).await;
    live.admin_sql(&format!(
        "ALTER USER '{ACCOUNT}'@'%' IDENTIFIED BY 'Second-pw-1!' RETAIN CURRENT PASSWORD"
    ))
    .await;
    assert!(live.logs_in(ACCOUNT, "Initial-pw-1!").await);
    assert!(live.logs_in(ACCOUNT, "Second-pw-1!").await);

    let ctx = live.ctx(&plaintext(&live), ACCOUNT, "Third-pw-1!");
    DatabaseIntegration::new()
        .rotate(&ctx)
        .await
        .expect("rotate");

    assert!(live.logs_in(ACCOUNT, "Third-pw-1!").await);
    assert!(!live.logs_in(ACCOUNT, "Second-pw-1!").await);
    assert!(
        !live.logs_in(ACCOUNT, "Initial-pw-1!").await,
        "the retained secondary password still works"
    );
    live.drop_account(ACCOUNT).await;
}

/// Finding 45: an account whose plugin takes no password is refused and left as it was.
#[tokio::test]
#[ignore = "needs a live MySQL"]
async fn mysql_socket_accounts_are_refused() {
    let live = Live::from_env();
    assert!(!live.is_mariadb().await, "this test needs MySQL");
    let loaded = live
        .mysql_column(
            "SELECT plugin_name FROM information_schema.plugins WHERE plugin_name = 'auth_socket'",
        )
        .await;
    if loaded.is_empty() {
        live.admin_sql("INSTALL PLUGIN auth_socket SONAME 'auth_socket.so'")
            .await;
    }
    live.admin_sql("DROP USER IF EXISTS 'bwac_live_sock'@'localhost'")
        .await;
    live.admin_sql("CREATE USER 'bwac_live_sock'@'localhost' IDENTIFIED WITH auth_socket")
        .await;
    let ctx = live.ctx(
        &plaintext(&live),
        "bwac_live_sock@localhost",
        "Plain-new-pw-1!",
    );
    let err = DatabaseIntegration::new()
        .rotate(&ctx)
        .await
        .expect_err("no password to set");
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_eq!(
        err.detail.as_str(),
        "error kind: UnsupportedAccountAuthentication"
    );
    let plugin = live
        .mysql_column("SELECT plugin FROM mysql.user WHERE User = 'bwac_live_sock'")
        .await;
    assert_eq!(plugin, ["auth_socket"]);
    live.admin_sql("DROP USER 'bwac_live_sock'@'localhost'")
        .await;
}

/// Finding 48: a plaintext `caching_sha2_password` login can't carry a long password. The client
/// library panics on one, so a rotation to it is refused and an admin with one fails cleanly.
#[tokio::test]
#[ignore = "needs a live MySQL 8 reached without TLS"]
async fn long_passwords_over_plaintext_caching_sha2_fail_without_a_panic() {
    let live = Live::from_env();
    assert!(!live.is_mariadb().await, "this test needs MySQL");
    live.create_account(ACCOUNT).await;
    let integration = DatabaseIntegration::new();

    let longest = format!("{}{}", "Aa1!", "x".repeat(209));
    assert_eq!(longest.len(), 213);
    let ctx = live.ctx(&plaintext(&live), ACCOUNT, &longest);
    integration
        .rotate(&ctx)
        .await
        .expect("rotate to the longest");
    integration.verify(&ctx).await.expect("verify the longest");

    let too_long = format!("{longest}x");
    let ctx = live.ctx(&plaintext(&live), ACCOUNT, &too_long);
    let err = integration.rotate(&ctx).await.expect_err("too long");
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_eq!(
        err.detail.as_str(),
        "error kind: PasswordTooLongForPlaintextLogin"
    );
    assert!(
        live.logs_in(ACCOUNT, &longest).await,
        "the account was changed"
    );

    // An admin whose password is too long can't log in over plaintext, and says so instead of
    // unwinding.
    live.admin_sql("DROP USER IF EXISTS 'bwac_live_longadm'@'%'")
        .await;
    live.admin_sql(&format!(
        "CREATE USER 'bwac_live_longadm'@'%' IDENTIFIED BY '{too_long}'"
    ))
    .await;
    live.admin_sql("GRANT CREATE USER ON *.* TO 'bwac_live_longadm'@'%'")
        .await;
    let mut vars = plaintext(&live);
    vars.retain(|(k, _)| *k != DB_ADMIN_USER_SUFFIX && *k != DB_ADMIN_PASSWORD_SUFFIX);
    vars.push((DB_ADMIN_USER_SUFFIX, "bwac_live_longadm".into()));
    vars.push((DB_ADMIN_PASSWORD_SUFFIX, too_long.clone()));
    let err = integration
        .rotate(&live.ctx(&vars, ACCOUNT, "Plain-new-pw-1!"))
        .await
        .expect_err("admin can't log in");
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_eq!(err.detail.as_str(), "error kind: ClientPanic");
    live.admin_sql("DROP USER 'bwac_live_longadm'@'%'").await;

    // A password set outside the connector can't be verified over plaintext either.
    live.admin_sql(&format!(
        "ALTER USER '{ACCOUNT}'@'%' IDENTIFIED BY '{too_long}'"
    ))
    .await;
    let err = integration
        .verify(&live.ctx(&plaintext(&live), ACCOUNT, &too_long))
        .await
        .expect_err("can't log in");
    assert_eq!(err.detail.as_str(), "error kind: ClientPanic");
    live.drop_account(ACCOUNT).await;
}

/// Finding 50: a server that forces a multibyte client charset on the session can't turn a
/// password into more `ALTER USER` clauses.
#[tokio::test]
#[ignore = "needs a live MySQL or MariaDB whose admin may set global variables"]
async fn a_multibyte_server_charset_cannot_inject_through_the_password() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    live.drop_account("bwac_live_bystander").await;
    live.admin_sql("CREATE USER 'bwac_live_bystander'@'%' IDENTIFIED BY 'Bystander-pw-1!'")
        .await;
    live.admin_sql("DROP USER IF EXISTS 'bwac_live_gbkadm'@'%'")
        .await;
    // No SUPER and no CONNECTION_ADMIN, so the server's init_connect applies to this session.
    live.admin_sql("CREATE USER 'bwac_live_gbkadm'@'%' IDENTIFIED BY 'Admin-pw-1!'")
        .await;
    live.admin_sql("GRANT CREATE USER, SELECT ON *.* TO 'bwac_live_gbkadm'@'%'")
        .await;
    live.admin_sql("GRANT SELECT ON mysql.* TO 'bwac_live_gbkadm'@'%'")
        .await;
    let previous = live
        .mysql_column("SELECT @@global.init_connect")
        .await
        .remove(0);
    live.admin_sql("SET GLOBAL init_connect = 'SET NAMES gbk'")
        .await;

    let mut vars = plaintext(&live);
    vars.retain(|(k, _)| *k != DB_ADMIN_USER_SUFFIX && *k != DB_ADMIN_PASSWORD_SUFFIX);
    vars.push((DB_ADMIN_USER_SUFFIX, "bwac_live_gbkadm".into()));
    vars.push((DB_ADMIN_PASSWORD_SUFFIX, "Admin-pw-1!".into()));
    // U+7E17 ends in 0x5C, so a gbk reader takes it and the escaping backslash after it as one
    // character and sees the next quote as the end of the literal.
    let hostile = "\u{7e17}\\' , 'bwac_live_bystander'@'%' IDENTIFIED BY '-- ";
    let result = DatabaseIntegration::new()
        .rotate(&live.ctx(&vars, ACCOUNT, hostile))
        .await;

    live.admin_sql(&format!(
        "SET GLOBAL init_connect = '{}'",
        previous.replace('\'', "''")
    ))
    .await;
    let account_login = live.logs_in(ACCOUNT, hostile).await;
    let bystander_login = live.logs_in("bwac_live_bystander", "Bystander-pw-1!").await;
    live.admin_sql("DROP USER IF EXISTS 'bwac_live_gbkadm'@'%'")
        .await;
    live.admin_sql("DROP USER IF EXISTS 'bwac_live_bystander'@'%'")
        .await;
    live.drop_account(ACCOUNT).await;
    result.expect("rotate");
    assert!(account_login, "the account does not hold the password");
    assert!(bystander_login, "another account was changed");
}

/// A session in `NO_BACKSLASH_ESCAPES` mode reads a backslash literally, so an escaped password
/// would be stored as a different one. The admin session clears the mode, whether the server sets
/// it globally or through `init_connect` for an admin that can't override it.
#[tokio::test]
#[ignore = "needs a live MySQL or MariaDB whose admin may set global variables"]
async fn no_backslash_escapes_mode_does_not_change_the_stored_password() {
    let live = Live::from_env();
    let password = "a\\'b\\\\c'\\Zz9!";
    let previous = live
        .mysql_column("SELECT @@global.sql_mode")
        .await
        .remove(0);
    let modes = [
        "NO_BACKSLASH_ESCAPES",
        "NO_BACKSLASH_ESCAPES,ANSI_QUOTES",
        "ANSI_QUOTES,NO_BACKSLASH_ESCAPES,PIPES_AS_CONCAT",
    ];
    let mut outcomes = Vec::new();
    for mode in modes {
        live.create_account(ACCOUNT).await;
        live.admin_sql(&format!("SET GLOBAL sql_mode = '{mode}'"))
            .await;
        let result = live.rotate_to(ACCOUNT, password).await;
        live.admin_sql(&format!(
            "SET GLOBAL sql_mode = '{}'",
            previous.replace('\'', "''")
        ))
        .await;
        outcomes.push((mode, result, live.logs_in(ACCOUNT, password).await));
    }
    live.drop_account(ACCOUNT).await;
    for (mode, result, logs_in) in outcomes {
        result.unwrap_or_else(|e| panic!("{mode}: {e}"));
        assert!(logs_in, "{mode}: the account does not hold the password");
    }
}

/// Account names with non-ASCII characters are quoted into the statement and matched against
/// `mysql.user` exactly, for rotate, verify and terminate.
#[tokio::test]
#[ignore = "needs a live MySQL or MariaDB"]
async fn multibyte_account_names_rotate_verify_and_terminate() {
    let live = Live::from_env();
    for name in ["bwac_é漢", "bwac_Ж語_x", "bwac_ü'q"] {
        let quoted = name.replace('\'', "''");
        live.admin_sql(&format!("DROP USER IF EXISTS '{quoted}'@'%'"))
            .await;
        live.admin_sql(&format!(
            "CREATE USER '{quoted}'@'%' IDENTIFIED BY 'Initial-pw-1!'"
        ))
        .await;
        let ctx = live.ctx(&plaintext(&live), name, "New-pw-é1!");
        let integration = DatabaseIntegration::new();
        let rotated = integration.rotate(&ctx).await;
        let verified = integration.verify(&ctx).await;
        let terminated = integration.terminate_sessions(&ctx).await;
        let logs_in = live.logs_in(name, "New-pw-é1!").await;
        let old_works = live.logs_in(name, "Initial-pw-1!").await;
        live.admin_sql(&format!("DROP USER IF EXISTS '{quoted}'@'%'"))
            .await;
        rotated.unwrap_or_else(|e| panic!("{name}: rotate: {e}"));
        verified.unwrap_or_else(|e| panic!("{name}: verify: {e}"));
        terminated.unwrap_or_else(|e| panic!("{name}: terminate: {e}"));
        assert!(logs_in, "{name}: new password refused");
        assert!(!old_works, "{name}: old password still works");
    }
}

/// Finding 58: a server in read-only mode takes the write from an admin with SUPER, and a replica
/// would then differ from its primary, so the rotation is refused.
#[tokio::test]
#[ignore = "needs a live MySQL or MariaDB whose admin may set global variables"]
async fn a_read_only_server_is_refused_even_for_a_super_admin() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    live.admin_sql("SET GLOBAL read_only = ON").await;
    let ctx = live.ctx(&plaintext(&live), ACCOUNT, "Plain-new-pw-1!");
    let result = DatabaseIntegration::new().rotate(&ctx).await;
    live.admin_sql("SET GLOBAL read_only = OFF").await;
    let unchanged = live.logs_in(ACCOUNT, "Initial-pw-1!").await;
    live.drop_account(ACCOUNT).await;
    let err = result.expect_err("read-only server");
    assert_eq!(err.detail.as_str(), "error kind: ServerReadOnly");
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert!(unchanged, "the password was changed");
}

impl Live {
    /// The host the server sees this machine connect from.
    async fn own_host(&self) -> String {
        let host = self
            .mysql_column(
                "SELECT host FROM information_schema.processlist WHERE id = CONNECTION_ID()",
            )
            .await
            .remove(0);
        super::mysql::strip_port(&host).to_owned()
    }

    async fn rotate_to(
        &self,
        identity: &str,
        password: &str,
    ) -> Result<(), crate::integrations::IntegrationError> {
        DatabaseIntegration::new()
            .rotate(&self.ctx(&plaintext(self), identity, password))
            .await
    }
}

/// Findings 14, 17, 20 and 44: padded names reach neither the admin nor another account, and the
/// quoted notation names the account it quotes.
#[tokio::test]
#[ignore = "needs a live MySQL or MariaDB"]
async fn mysql_identities_are_padded_or_quoted_safely() {
    let live = Live::from_env();
    let admin = live
        .vars
        .iter()
        .find(|(k, _)| *k == DB_ADMIN_USER_SUFFIX)
        .unwrap()
        .1
        .clone();
    live.admin_sql("DROP USER IF EXISTS 'bwac_live_q'@'%'")
        .await;
    live.admin_sql("CREATE USER 'bwac_live_q'@'%' IDENTIFIED BY 'Old-pw-1!'")
        .await;
    for padded in [
        format!("{admin} "),
        format!("{admin} @%"),
        "bwac_live_q ".to_owned(),
    ] {
        let err = live
            .rotate_to(&padded, "New-pw-1!")
            .await
            .expect_err("refused");
        assert_eq!(err.detail.as_str(), "error kind: InvalidAccountIdentity");
        assert_eq!(err.effect, TargetEffect::NotApplied);
    }
    assert!(live.logs_in("bwac_live_q", "Old-pw-1!").await);
    for quoted in [
        "'bwac_live_q'@'%'",
        "`bwac_live_q`@`%`",
        "\"bwac_live_q\"",
        "bwac_live_q@'%'",
    ] {
        let password = format!("New-{}-pw-1!", quoted.len());
        live.rotate_to(quoted, &password).await.expect(quoted);
        assert!(live.logs_in("bwac_live_q", &password).await, "{quoted}");
    }
    live.admin_sql("DROP USER 'bwac_live_q'@'%'").await;
}

/// Findings 6, 9, 10 and 61: verify names the account it checked. A login that another account
/// of the same user name answers, or that no account answers, is not reported as a refused
/// password.
#[tokio::test]
#[ignore = "needs a live MySQL or MariaDB"]
async fn mysql_verify_follows_the_account_host() {
    let live = Live::from_env();
    let own = live.own_host().await;
    live.admin_sql("DROP USER IF EXISTS 'bwac_live_h'@'%'")
        .await;
    live.admin_sql(&format!("DROP USER IF EXISTS 'bwac_live_h'@'{own}'"))
        .await;
    live.admin_sql("DROP USER IF EXISTS 'bwac_live_far'@'10.255.255.1'")
        .await;
    live.admin_sql("CREATE USER 'bwac_live_h'@'%' IDENTIFIED BY 'Old-pw-1!'")
        .await;
    live.admin_sql(&format!(
        "CREATE USER 'bwac_live_h'@'{own}' IDENTIFIED BY 'Other-pw-1!'"
    ))
    .await;
    live.admin_sql("CREATE USER 'bwac_live_far'@'10.255.255.1' IDENTIFIED BY 'Old-pw-1!'")
        .await;

    live.rotate_to("bwac_live_h@%", "New-pw-1!")
        .await
        .expect("rotates the wildcard account");
    let verify = |identity: &'static str, password: &'static str| {
        let ctx = live.ctx(&plaintext(&live), identity, password);
        async move { DatabaseIntegration::new().verify(&ctx).await }
    };
    let err = verify("bwac_live_h@%", "New-pw-1!")
        .await
        .expect_err("shadowed");
    assert_eq!(err.detail.as_str(), "error kind: LoginAccountNotReachable");
    assert_eq!(err.effect, TargetEffect::Applied);
    verify(
        Box::leak(format!("bwac_live_h@{own}").into_boxed_str()),
        "Other-pw-1!",
    )
    .await
    .expect("the specific account answers its own login");
    let err = verify("bwac_live_far@10.255.255.1", "Old-pw-1!")
        .await
        .expect_err("far");
    assert_eq!(err.detail.as_str(), "error kind: LoginAccountNotReachable");

    live.admin_sql("DROP USER 'bwac_live_h'@'%'").await;
    live.admin_sql(&format!("DROP USER 'bwac_live_h'@'{own}'"))
        .await;
    live.admin_sql("DROP USER 'bwac_live_far'@'10.255.255.1'")
        .await;
}

/// Findings 19, 46, 51, 55 and 76: sessions are matched exactly, only the rotated account's host
/// loses them, and a refused kill neither hides behind success nor stops the others.
#[tokio::test]
#[ignore = "needs a live MySQL or MariaDB whose admin holds PROCESS and CONNECTION_ADMIN"]
async fn mysql_termination_is_exact_and_honest() {
    let live = Live::from_env();
    let own = live.own_host().await;
    for user in ["bwac_live_t", "BWAC_LIVE_T", "bwac_live_tx"] {
        live.admin_sql(&format!("DROP USER IF EXISTS '{user}'@'%'"))
            .await;
        live.admin_sql(&format!("CREATE USER '{user}'@'%' IDENTIFIED BY 'Pw-1!'"))
            .await;
    }
    live.admin_sql(&format!("DROP USER IF EXISTS 'bwac_live_t'@'{own}'"))
        .await;
    live.admin_sql(&format!(
        "CREATE USER 'bwac_live_t'@'{own}' IDENTIFIED BY 'Pw-1!'"
    ))
    .await;
    // the wildcard account is shadowed from here, so open its sessions through the case twin
    let mut target = Session::open_as(&live, "bwac_live_t", "Pw-1!").await;
    let mut twin = Session::open_as(&live, "BWAC_LIVE_T", "Pw-1!").await;
    let mut longer = Session::open_as(&live, "bwac_live_tx", "Pw-1!").await;

    DatabaseIntegration::new()
        .terminate_sessions(&live.ctx(&plaintext(&live), &format!("bwac_live_t@{own}"), "x"))
        .await
        .expect("terminates");
    assert!(
        !target.is_alive().await,
        "the rotated account's session is gone"
    );
    assert!(twin.is_alive().await, "a case variant is another account");
    assert!(longer.is_alive().await, "so is a longer name");

    for user in ["bwac_live_t", "BWAC_LIVE_T", "bwac_live_tx"] {
        live.admin_sql(&format!("DROP USER '{user}'@'%'")).await;
    }
    live.admin_sql(&format!("DROP USER 'bwac_live_t'@'{own}'"))
        .await;
}

/// Finding 76 and 46: an admin without PROCESS can't see the account's sessions, so the job says
/// so instead of reporting success.
#[tokio::test]
#[ignore = "needs a live MySQL or MariaDB whose admin may create users and grant"]
async fn mysql_termination_without_process_is_refused() {
    let live = Live::from_env();
    for user in ["bwac_live_np", "bwac_live_npadm"] {
        live.admin_sql(&format!("DROP USER IF EXISTS '{user}'@'%'"))
            .await;
    }
    live.admin_sql("CREATE USER 'bwac_live_np'@'%' IDENTIFIED BY 'Pw-1!'")
        .await;
    live.admin_sql("CREATE USER 'bwac_live_npadm'@'%' IDENTIFIED BY 'Adm-pw-1!'")
        .await;
    live.admin_sql("GRANT CREATE USER ON *.* TO 'bwac_live_npadm'@'%'")
        .await;
    let mut session = Session::open_as(&live, "bwac_live_np", "Pw-1!").await;

    let vars = live.with(DB_ADMIN_USER_SUFFIX, "bwac_live_npadm");
    let vars: Vec<_> = vars
        .into_iter()
        .filter(|(k, _)| {
            ![
                DB_ADMIN_PASSWORD_SUFFIX,
                DB_TLS_SUFFIX,
                CA_CERTIFICATE_SUFFIX,
            ]
            .contains(k)
        })
        .chain([
            (DB_ADMIN_PASSWORD_SUFFIX, "Adm-pw-1!".to_owned()),
            (DB_TLS_SUFFIX, "disabled".to_owned()),
        ])
        .collect();
    let err = DatabaseIntegration::new()
        .terminate_sessions(&live.ctx(&vars, "bwac_live_np", "x"))
        .await
        .expect_err("cannot see the sessions");
    assert_eq!(err.detail.as_str(), "error kind: PermissionDenied");
    assert!(session.is_alive().await);

    for user in ["bwac_live_np", "bwac_live_npadm"] {
        live.admin_sql(&format!("DROP USER '{user}'@'%'")).await;
    }
}

/// An admin with `CREATE USER` but no `SELECT` on the account tables is told what it lacks, and
/// nothing is written.
#[tokio::test]
#[ignore = "needs a live MySQL or MariaDB whose admin may create users and grant"]
async fn an_admin_that_cannot_read_the_account_tables_is_named() {
    let live = Live::from_env();
    live.create_account(ACCOUNT).await;
    live.admin_sql("DROP USER IF EXISTS 'bwac_live_cuadm'@'%'")
        .await;
    live.admin_sql("CREATE USER 'bwac_live_cuadm'@'%' IDENTIFIED BY 'Adm-pw-1!'")
        .await;
    live.admin_sql("GRANT CREATE USER ON *.* TO 'bwac_live_cuadm'@'%'")
        .await;
    let vars: Vec<_> = plaintext(&live)
        .into_iter()
        .filter(|(k, _)| ![DB_ADMIN_USER_SUFFIX, DB_ADMIN_PASSWORD_SUFFIX].contains(k))
        .chain([
            (DB_ADMIN_USER_SUFFIX, "bwac_live_cuadm".to_owned()),
            (DB_ADMIN_PASSWORD_SUFFIX, "Adm-pw-1!".to_owned()),
        ])
        .collect();
    let err = DatabaseIntegration::new()
        .rotate(&live.ctx(&vars, ACCOUNT, "Cu-new-pw-1!"))
        .await
        .expect_err("cannot read the account");
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert_eq!(err.detail.as_str(), "error kind: AdminCannotReadAccounts");
    assert!(live.logs_in(ACCOUNT, "Initial-pw-1!").await);
    live.admin_sql("DROP USER 'bwac_live_cuadm'@'%'").await;
    live.drop_account(ACCOUNT).await;
}

/// Findings 56, 61, 62, 74: states of the admin and of the rotated account that used to surface as
/// bare error codes have stable names.
#[tokio::test]
#[ignore = "needs a live MySQL 8 or MariaDB whose admin may create users"]
async fn mysql_login_states_have_stable_names() {
    let live = Live::from_env();
    for user in ["bwac_live_s", "bwac_live_sadm"] {
        live.admin_sql(&format!("DROP USER IF EXISTS '{user}'@'%'"))
            .await;
    }
    live.admin_sql("CREATE USER 'bwac_live_s'@'%' IDENTIFIED BY 'Pw-1!'")
        .await;
    live.admin_sql("CREATE USER 'bwac_live_sadm'@'%' IDENTIFIED BY 'Adm-pw-1!'")
        .await;
    live.admin_sql("GRANT CREATE USER, SELECT ON *.* TO 'bwac_live_sadm'@'%'")
        .await;
    let as_admin = |live: &Live| {
        let mut vars: Vec<_> = live
            .vars
            .iter()
            .filter(|(k, _)| {
                ![
                    DB_ADMIN_USER_SUFFIX,
                    DB_ADMIN_PASSWORD_SUFFIX,
                    DB_TLS_SUFFIX,
                    CA_CERTIFICATE_SUFFIX,
                ]
                .contains(k)
            })
            .cloned()
            .collect();
        vars.push((DB_ADMIN_USER_SUFFIX, "bwac_live_sadm".to_owned()));
        vars.push((DB_ADMIN_PASSWORD_SUFFIX, "Adm-pw-1!".to_owned()));
        vars.push((DB_TLS_SUFFIX, "disabled".to_owned()));
        vars
    };

    live.admin_sql("ALTER USER 'bwac_live_sadm'@'%' ACCOUNT LOCK")
        .await;
    let err = DatabaseIntegration::new()
        .rotate(&live.ctx(&as_admin(&live), "bwac_live_s", "New-pw-1!"))
        .await
        .expect_err("locked admin");
    assert_eq!(
        err.detail.as_str(),
        "error kind: AdminAccountLockedOrExpired"
    );
    assert_eq!(err.effect, TargetEffect::NotApplied);
    assert!(
        live.logs_in("bwac_live_s", "Pw-1!").await,
        "the target is unchanged"
    );
    live.admin_sql("ALTER USER 'bwac_live_sadm'@'%' ACCOUNT UNLOCK")
        .await;

    live.admin_sql("ALTER USER 'bwac_live_s'@'%' WITH MAX_USER_CONNECTIONS 1")
        .await;
    let mut held = Session::open_as(&live, "bwac_live_s", "Pw-1!").await;
    let err = DatabaseIntegration::new()
        .verify(&live.ctx(&plaintext(&live), "bwac_live_s", "Pw-1!"))
        .await
        .expect_err("limit reached");
    assert_eq!(err.retry, Retry::Transient);
    assert_eq!(err.code, RotationFailureCode::TargetUnreachable);
    assert_eq!(err.detail.as_str(), "error kind: ServerBusy");
    assert!(held.is_alive().await);

    let err = DatabaseIntegration::new()
        .rotate(&live.ctx(
            &live.with(DB_HOST_SUFFIX, "nonexistent.invalid"),
            "bwac_live_s",
            "New-pw-1!",
        ))
        .await
        .expect_err("no such host");
    assert_eq!(err.detail.as_str(), "error kind: HostNotFound");

    for user in ["bwac_live_s", "bwac_live_sadm"] {
        live.admin_sql(&format!("DROP USER '{user}'@'%'")).await;
    }
}
