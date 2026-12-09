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
    match live.engine {
        Engine::Postgres => assert_eq!(err.detail.as_str(), "error kind: PasswordPolicyRejected"),
        // MariaDB answers a refused password with the same code as a missing account.
        Engine::MySql => assert!(
            [
                "error kind: PasswordPolicyRejected",
                "error kind: AccountMissingOrPasswordRejected"
            ]
            .contains(&err.detail.as_str()),
            "{err}"
        ),
    }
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
    assert!(!logs.is_empty(), "the capture saw nothing");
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
