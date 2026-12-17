//! Databases (PostgreSQL, MySQL and MariaDB), rotated by an administrative password reset over a
//! privileged connection.
//!
//! `rotate` connects as `DB_ADMIN_USER` and resets the password of the account named by the
//! account identity: `ALTER ROLE ... PASSWORD` with a SCRAM-SHA-256 verifier computed by the
//! connector on PostgreSQL, `ALTER USER ... IDENTIFIED BY` on MySQL and `ALTER USER ... IDENTIFIED
//! VIA ... USING PASSWORD` on MariaDB, which keeps the account's auth plugins. An empty new
//! password is refused, since every engine would take it as removing the password. A reset doesn't
//! need the current password, so a retry can resend the same one. `verify` opens a fresh connection
//! as the rotated account with the new password. `terminate_sessions` ends the account's other
//! sessions with `pg_terminate_backend` or `KILL`.
//!
//! Every connection requires TLS, with the certificate chain and host name verified, unless the
//! target sets `DB_TLS=disabled`. There is no encrypt-without-verifying mode.
//!
//! The password statements are utility commands that take no bind parameters, so the account name
//! and the password are quoted by the per-engine functions, which are unit tested against hostile
//! input. Statements that can bind parameters, such as the session lookups, do.
//!
//! What a failure says about the target depends on its [`Phase`](failure::Phase). A failure before
//! the write and a rejected write both leave the target unchanged, while a write that got no
//! answer may have landed. Once a write in an attempt has gone unanswered, a later try that fails
//! before writing reports the effect as unknown, and a permanent rejection is followed by a login
//! as the account with the new password: an accepted login proves the write landed, so the try
//! succeeds, and anything else leaves the effect unknown. The admin session also sets a server-side
//! time limit below [`TIMEOUTS`], so a blocked write is cancelled on the server instead of landing
//! after the connector gave up on it. Operator-facing behaviour is in the crate README.

// The engine drivers that use the connection settings, failure mapping, TLS setup and timeouts
// arrive in the following changes, so until then only the tests read them.
#![allow(
    dead_code,
    reason = "used by the engine drivers added in the next changes"
)]

mod failure;
mod settings;
mod tls;

use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use async_trait::async_trait;
use bitwarden_pam::RotationFailureCode;

use self::settings::{Engine, Target, Tls};
use super::{Integration, IntegrationError, RotateContext, TargetEffect};
use crate::error::{Retry, SafeDetail};

/// The client crates set no overall timeout, so without these a server that stops answering would
/// hang the rotation.
struct Timeouts {
    connect: Duration,
    operation: Duration,
    /// How long the server may work on the password statement, lock waits included. It stays well
    /// below `operation` so the server cancels a blocked write and answers before the client gives
    /// up; otherwise the write would stay queued and could land after a later try or attempt.
    server_statement: Duration,
    close: Duration,
}

const TIMEOUTS: Timeouts = Timeouts {
    connect: Duration::from_secs(15),
    operation: Duration::from_secs(30),
    server_statement: Duration::from_secs(20),
    close: Duration::from_secs(5),
};

/// The engine-specific half of each [`Integration`] operation.
#[async_trait]
trait Driver: Send + Sync {
    async fn reset_password(
        &self,
        target: &Target<'_>,
        identity: &str,
        new_password: &str,
    ) -> Result<(), IntegrationError>;

    /// Opens a connection as the account with the new password. A refused login is a
    /// [`RotationFailureCode::VerificationFailed`] error.
    async fn verify_login(
        &self,
        target: &Target<'_>,
        identity: &str,
        new_password: &str,
    ) -> Result<(), IntegrationError>;

    /// Ends the account's sessions other than the admin connection's own.
    async fn terminate_sessions(
        &self,
        target: &Target<'_>,
        identity: &str,
    ) -> Result<(), IntegrationError>;
}

/// The target is fine but the account or password can't be turned into a statement.
fn account_error(kind: &'static str) -> IntegrationError {
    IntegrationError::new(
        Retry::Permanent,
        TargetEffect::NotApplied,
        RotationFailureCode::TargetRejected,
        SafeDetail::from_kind(kind),
    )
}

/// Stands in for an engine whose driver is not built yet. Every operation is refused before
/// anything is sent, so the target is unchanged and a retry would fail the same way.
struct UnavailableDriver;

#[async_trait]
impl Driver for UnavailableDriver {
    async fn reset_password(
        &self,
        _target: &Target<'_>,
        _identity: &str,
        _new_password: &str,
    ) -> Result<(), IntegrationError> {
        Err(account_error("EngineDriverUnavailable"))
    }

    async fn verify_login(
        &self,
        _target: &Target<'_>,
        _identity: &str,
        _new_password: &str,
    ) -> Result<(), IntegrationError> {
        Err(account_error("EngineDriverUnavailable"))
    }

    async fn terminate_sessions(
        &self,
        _target: &Target<'_>,
        _identity: &str,
    ) -> Result<(), IntegrationError> {
        Err(account_error("EngineDriverUnavailable"))
    }
}

pub(crate) struct DatabaseIntegration {
    postgres: Arc<dyn Driver>,
    mysql: Arc<dyn Driver>,
}

impl std::fmt::Debug for DatabaseIntegration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseIntegration")
            .finish_non_exhaustive()
    }
}

impl DatabaseIntegration {
    pub(crate) fn new() -> Self {
        Self::with_drivers(Arc::new(UnavailableDriver), Arc::new(UnavailableDriver))
    }

    fn with_drivers(postgres: Arc<dyn Driver>, mysql: Arc<dyn Driver>) -> Self {
        Self { postgres, mysql }
    }

    fn driver(&self, engine: Engine) -> &dyn Driver {
        match engine {
            Engine::Postgres => &*self.postgres,
            Engine::MySql => &*self.mysql,
        }
    }
}

fn as_applied(mut err: IntegrationError) -> IntegrationError {
    err.effect = TargetEffect::Applied;
    err
}

fn warn_if_plaintext(target: &Target<'_>, ctx: &RotateContext) {
    if target.tls == Tls::Disabled {
        tracing::warn!(target_system_id = %ctx.target_system_id, "database target has TLS disabled");
    }
}

#[async_trait]
impl Integration for DatabaseIntegration {
    async fn rotate(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        // An earlier try of this attempt had the same empty password, so it wrote nothing either.
        if ctx.new_password.is_empty() {
            return Err(account_error("EmptyPassword"));
        }
        let earlier_write_unanswered = ctx.write_unanswered.load(Ordering::SeqCst);
        let target = match Target::resolve(&ctx.creds) {
            Ok(target) => target,
            Err(mut err) => {
                // No statement goes out on this try, but an earlier write may have landed, and
                // that record must outlive the failed try.
                if earlier_write_unanswered && err.effect == TargetEffect::NotApplied {
                    err.effect = TargetEffect::Unknown;
                }
                return Err(err);
            }
        };
        warn_if_plaintext(&target, ctx);
        let driver = self.driver(target.engine);

        let mut written = driver
            .reset_password(&target, &ctx.account_identity, &ctx.new_password)
            .await;
        if let Err(err) = &written
            && earlier_write_unanswered
            && err.effect == TargetEffect::NotApplied
        {
            // This try changed nothing, but the earlier write may have landed. Only a permanent
            // rejection is worth a login, since the same try would fail the same way, and a
            // failed login can count towards an account lockout. No one else knows this
            // attempt's password, so an accepted login proves the earlier write landed. A refused
            // one proves nothing: NOLOGIN, an expired VALID UNTIL, a pg_hba or host rule, or a
            // TLS requirement refuse a correct password the same way as a wrong one.
            let proven = err.retry == Retry::Permanent
                && driver
                    .verify_login(&target, &ctx.account_identity, &ctx.new_password)
                    .await
                    .is_ok();
            if proven {
                written = Ok(());
            } else if let Err(err) = &mut written {
                err.effect = TargetEffect::Unknown;
            }
        }
        let unanswered = matches!(&written, Err(err) if err.effect == TargetEffect::Unknown);
        ctx.write_unanswered.store(unanswered, Ordering::SeqCst);
        written
    }

    async fn verify(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        // A login with the new password can't be stale, unlike a metadata read.
        let target = Target::resolve(&ctx.creds).map_err(as_applied)?;
        warn_if_plaintext(&target, ctx);
        self.driver(target.engine)
            .verify_login(&target, &ctx.account_identity, &ctx.new_password)
            .await
    }

    async fn terminate_sessions(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        let target = Target::resolve(&ctx.creds).map_err(as_applied)?;
        warn_if_plaintext(&target, ctx);
        self.driver(target.engine)
            .terminate_sessions(&target, &ctx.account_identity)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, atomic::AtomicUsize};

    use chrono::Utc;
    use uuid::Uuid;

    use super::{failure::Failure, *};
    use crate::resolver::{ResolvedCredentials, env::*};

    const NEW_PASSWORD: &str = "new-pw-sentinel";
    const ADMIN_PASSWORD: &str = "admin-pw-sentinel";

    /// Answers from a script and counts each call.
    struct FakeDriver {
        reset: Mutex<Vec<Result<(), IntegrationError>>>,
        login: Mutex<Vec<Result<(), IntegrationError>>>,
        resets: AtomicUsize,
        logins: AtomicUsize,
    }

    impl FakeDriver {
        fn new(
            reset: Vec<Result<(), IntegrationError>>,
            login: Vec<Result<(), IntegrationError>>,
        ) -> Arc<Self> {
            Arc::new(Self {
                reset: Mutex::new(reset),
                login: Mutex::new(login),
                resets: AtomicUsize::new(0),
                logins: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait]
    impl Driver for FakeDriver {
        async fn reset_password(
            &self,
            _: &Target<'_>,
            _: &str,
            _: &str,
        ) -> Result<(), IntegrationError> {
            self.resets.fetch_add(1, Ordering::SeqCst);
            self.reset.lock().unwrap().remove(0)
        }

        async fn verify_login(
            &self,
            _: &Target<'_>,
            _: &str,
            _: &str,
        ) -> Result<(), IntegrationError> {
            self.logins.fetch_add(1, Ordering::SeqCst);
            self.login.lock().unwrap().remove(0)
        }

        async fn terminate_sessions(
            &self,
            _: &Target<'_>,
            _: &str,
        ) -> Result<(), IntegrationError> {
            Ok(())
        }
    }

    fn creds(engine: &str) -> ResolvedCredentials {
        let mut c = ResolvedCredentials::new();
        for (k, v) in [
            (DB_ENGINE_SUFFIX, engine),
            (DB_HOST_SUFFIX, "db.corp.example"),
            (DB_ADMIN_USER_SUFFIX, "rotator"),
            (DB_ADMIN_PASSWORD_SUFFIX, ADMIN_PASSWORD),
        ] {
            c.insert(k.into(), v.into());
        }
        c
    }

    fn ctx(engine: &str) -> RotateContext {
        RotateContext::new(
            Uuid::nil(),
            "app".into(),
            NEW_PASSWORD.into(),
            creds(engine),
            Utc::now(),
        )
    }

    fn unanswered() -> IntegrationError {
        Failure::Timeout.into_error(failure::Phase::Write, failure::Role::Admin)
    }

    fn rejected() -> IntegrationError {
        Failure::PermissionDenied.into_error(failure::Phase::Write, failure::Role::Admin)
    }

    fn refused_login() -> IntegrationError {
        Failure::AuthRejected.into_error(failure::Phase::AfterWrite, failure::Role::Rotated)
    }

    fn integration(postgres: &Arc<FakeDriver>, mysql: &Arc<FakeDriver>) -> DatabaseIntegration {
        DatabaseIntegration::with_drivers(postgres.clone(), mysql.clone())
    }

    #[derive(Clone, Default)]
    struct LogSink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for LogSink {
        type Writer = LogSink;

        fn make_writer(&self) -> LogSink {
            self.clone()
        }
    }

    #[tokio::test]
    async fn every_connection_to_a_plaintext_target_warns() {
        use tracing_subscriber::prelude::*;

        let sink = LogSink::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::registry().with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(sink.clone()),
            ),
        );
        let warnings = || {
            String::from_utf8(sink.0.lock().unwrap().clone())
                .unwrap()
                .matches("TLS disabled")
                .count()
        };
        let pg = FakeDriver::new(vec![Ok(()), Ok(())], vec![Ok(())]);
        let my = FakeDriver::new(vec![], vec![]);
        let integration = integration(&pg, &my);

        let mut plaintext = ctx("postgres");
        plaintext
            .creds
            .insert(DB_TLS_SUFFIX.into(), "disabled".into());
        integration.rotate(&plaintext).await.unwrap();
        assert_eq!(warnings(), 1);
        integration.verify(&plaintext).await.unwrap();
        assert_eq!(warnings(), 2);
        integration.terminate_sessions(&plaintext).await.unwrap();
        assert_eq!(warnings(), 3);

        integration.rotate(&ctx("postgres")).await.unwrap();
        assert_eq!(warnings(), 3, "TLS required logs nothing");
    }

    #[tokio::test]
    async fn the_engine_picks_the_driver() {
        let pg = FakeDriver::new(vec![Ok(())], vec![]);
        let my = FakeDriver::new(vec![Ok(())], vec![]);
        let integration = integration(&pg, &my);

        integration.rotate(&ctx("mariadb")).await.unwrap();
        assert_eq!(pg.resets.load(Ordering::SeqCst), 0);
        assert_eq!(my.resets.load(Ordering::SeqCst), 1);

        integration.rotate(&ctx("postgres")).await.unwrap();
        assert_eq!(pg.resets.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_empty_password_is_refused_before_any_connection() {
        for engine in ["postgres", "mysql", "mariadb"] {
            let pg = FakeDriver::new(vec![], vec![]);
            let my = FakeDriver::new(vec![], vec![]);
            let mut ctx = ctx(engine);
            ctx.new_password = String::new();
            let err = integration(&pg, &my)
                .rotate(&ctx)
                .await
                .expect_err("empty password");
            assert_eq!(err.code, RotationFailureCode::TargetRejected);
            assert_eq!(err.retry, Retry::Permanent);
            assert_eq!(err.effect, TargetEffect::NotApplied);
            assert_eq!(err.detail.as_str(), "error kind: EmptyPassword");
            assert_eq!(pg.resets.load(Ordering::SeqCst), 0);
            assert_eq!(my.resets.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn missing_credentials_fail_before_any_connection() {
        let pg = FakeDriver::new(vec![], vec![]);
        let my = FakeDriver::new(vec![], vec![]);
        let ctx = RotateContext::new(
            Uuid::nil(),
            "app".into(),
            NEW_PASSWORD.into(),
            ResolvedCredentials::new(),
            Utc::now(),
        );
        let err = integration(&pg, &my)
            .rotate(&ctx)
            .await
            .expect_err("no creds");
        assert_eq!(err.code, RotationFailureCode::CredentialsUnresolved);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.detail.as_str(), "error kind: DB_ENGINE");
    }

    #[tokio::test]
    async fn settings_failures_after_rotation_report_the_target_updated() {
        let pg = FakeDriver::new(vec![], vec![]);
        let my = FakeDriver::new(vec![], vec![]);
        let ctx = RotateContext::new(
            Uuid::nil(),
            "app".into(),
            NEW_PASSWORD.into(),
            ResolvedCredentials::new(),
            Utc::now(),
        );
        let integration = integration(&pg, &my);
        assert_eq!(
            integration.verify(&ctx).await.expect_err("no creds").effect,
            TargetEffect::Applied
        );
        assert_eq!(
            integration
                .terminate_sessions(&ctx)
                .await
                .expect_err("no creds")
                .effect,
            TargetEffect::Applied
        );
    }

    #[tokio::test]
    async fn a_rejection_with_no_earlier_unanswered_write_needs_no_probe() {
        let pg = FakeDriver::new(vec![Err(rejected())], vec![]);
        let my = FakeDriver::new(vec![], vec![]);
        let err = integration(&pg, &my)
            .rotate(&ctx("postgres"))
            .await
            .expect_err("rejected");
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(pg.logins.load(Ordering::SeqCst), 0);
    }

    fn unanswered_recorded(ctx: &RotateContext) -> bool {
        ctx.write_unanswered.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn an_accepted_login_after_an_unanswered_write_proves_the_rotation() {
        let pg = FakeDriver::new(vec![Err(unanswered()), Err(rejected())], vec![Ok(())]);
        let my = FakeDriver::new(vec![], vec![]);
        let integration = integration(&pg, &my);
        let ctx = ctx("postgres");

        let first = integration.rotate(&ctx).await.expect_err("unanswered");
        assert_eq!(first.effect, TargetEffect::Unknown);
        integration
            .rotate(&ctx)
            .await
            .expect("the login proved the earlier write landed");
        assert_eq!(pg.logins.load(Ordering::SeqCst), 1);
        assert!(!unanswered_recorded(&ctx));
    }

    #[tokio::test]
    async fn a_refused_login_after_an_unanswered_write_proves_nothing() {
        for login in [Err(refused_login()), Err(unanswered())] {
            let pg = FakeDriver::new(vec![Err(unanswered()), Err(rejected())], vec![login]);
            let my = FakeDriver::new(vec![], vec![]);
            let integration = integration(&pg, &my);
            let ctx = ctx("postgres");

            integration.rotate(&ctx).await.expect_err("unanswered");
            let second = integration.rotate(&ctx).await.expect_err("rejected");
            assert_eq!(second.effect, TargetEffect::Unknown);
            assert_eq!(second.code, RotationFailureCode::TargetRejected);
            assert_eq!(second.detail.as_str(), "error kind: PermissionDenied");
            assert_eq!(pg.logins.load(Ordering::SeqCst), 1);
            assert!(unanswered_recorded(&ctx));
        }
    }

    #[tokio::test]
    async fn the_record_survives_a_refused_login_until_a_later_login_settles_it() {
        let pg = FakeDriver::new(
            vec![Err(unanswered()), Err(rejected()), Err(rejected())],
            vec![Err(refused_login()), Ok(())],
        );
        let my = FakeDriver::new(vec![], vec![]);
        let integration = integration(&pg, &my);
        let ctx = ctx("postgres");

        integration.rotate(&ctx).await.expect_err("unanswered");
        let second = integration.rotate(&ctx).await.expect_err("rejected");
        assert_eq!(second.effect, TargetEffect::Unknown);
        integration.rotate(&ctx).await.expect("proven by the login");
        assert_eq!(pg.logins.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn another_account_on_the_same_target_keeps_its_own_record() {
        for other in [Ok(()), Err(unanswered()), Err(rejected())] {
            let pg = FakeDriver::new(
                vec![Err(unanswered()), other, Err(rejected())],
                vec![Ok(())],
            );
            let my = FakeDriver::new(vec![], vec![]);
            let integration = integration(&pg, &my);
            let a = ctx("postgres");
            let mut b = ctx("postgres");
            b.account_identity = "other".into();
            b.rotation_started_at = a.rotation_started_at + chrono::Duration::seconds(5);

            integration.rotate(&a).await.expect_err("a unanswered");
            let _ = integration.rotate(&b).await;
            integration
                .rotate(&a)
                .await
                .expect("a's earlier write is probed and proven");
            assert_eq!(pg.logins.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn unresolvable_credentials_after_an_unanswered_write_are_unknown() {
        let pg = FakeDriver::new(vec![Err(unanswered())], vec![]);
        let my = FakeDriver::new(vec![], vec![]);
        let integration = integration(&pg, &my);
        let mut ctx = ctx("postgres");

        integration.rotate(&ctx).await.expect_err("unanswered");
        let good = std::mem::take(&mut ctx.creds);
        let second = integration.rotate(&ctx).await.expect_err("no creds");
        assert_eq!(second.code, RotationFailureCode::CredentialsUnresolved);
        assert_eq!(second.effect, TargetEffect::Unknown);
        assert!(unanswered_recorded(&ctx));
        assert_eq!(pg.resets.load(Ordering::SeqCst), 1);
        ctx.creds = good;
        assert!(unanswered_recorded(&ctx));
    }

    #[tokio::test]
    async fn a_transient_failure_after_an_unanswered_write_is_unknown_without_a_login() {
        let busy = Failure::Busy.into_error(failure::Phase::Write, failure::Role::Admin);
        let pg = FakeDriver::new(vec![Err(unanswered()), Err(busy)], vec![]);
        let my = FakeDriver::new(vec![], vec![]);
        let integration = integration(&pg, &my);
        let ctx = ctx("postgres");

        integration.rotate(&ctx).await.expect_err("unanswered");
        let second = integration.rotate(&ctx).await.expect_err("busy");
        assert_eq!(second.effect, TargetEffect::Unknown);
        assert_eq!(pg.logins.load(Ordering::SeqCst), 0);
        assert!(unanswered_recorded(&ctx));
    }

    #[tokio::test]
    async fn a_later_attempt_does_not_inherit_an_unsettled_write() {
        let pg = FakeDriver::new(vec![Err(unanswered()), Err(rejected())], vec![]);
        let my = FakeDriver::new(vec![], vec![]);
        let integration = integration(&pg, &my);

        integration
            .rotate(&ctx("postgres"))
            .await
            .expect_err("unanswered");
        let mut next = ctx("postgres");
        next.rotation_started_at += chrono::Duration::seconds(1);
        let err = integration.rotate(&next).await.expect_err("rejected");
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(pg.logins.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_successful_write_settles_the_record() {
        let pg = FakeDriver::new(vec![Err(unanswered()), Ok(())], vec![]);
        let my = FakeDriver::new(vec![], vec![]);
        let integration = integration(&pg, &my);
        let ctx = ctx("postgres");

        integration.rotate(&ctx).await.expect_err("unanswered");
        assert!(unanswered_recorded(&ctx));
        integration.rotate(&ctx).await.unwrap();
        assert!(!unanswered_recorded(&ctx));
        assert_eq!(pg.logins.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_server_gives_up_on_a_write_well_before_the_client_does() {
        assert!(TIMEOUTS.server_statement + Duration::from_secs(5) <= TIMEOUTS.operation);
    }

    #[test]
    fn debug_holds_no_secrets() {
        let debug = format!("{:?}", DatabaseIntegration::new());
        assert!(!debug.contains(ADMIN_PASSWORD));
    }

    #[tokio::test]
    async fn errors_never_carry_the_passwords() {
        let pg = FakeDriver::new(vec![Err(rejected())], vec![]);
        let my = FakeDriver::new(vec![], vec![]);
        let err = integration(&pg, &my)
            .rotate(&ctx("postgres"))
            .await
            .expect_err("rejected");
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(!text.contains(NEW_PASSWORD), "{text}");
            assert!(!text.contains(ADMIN_PASSWORD), "{text}");
        }
    }
}
