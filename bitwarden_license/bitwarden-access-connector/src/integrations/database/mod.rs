//! Databases (PostgreSQL, MySQL and MariaDB), rotated by an administrative password reset over a
//! privileged connection.
//!
//! `rotate` connects as `DB_ADMIN_USER` and resets the password of the account named by the
//! account identity: `ALTER ROLE ... PASSWORD` on PostgreSQL, `ALTER USER ... IDENTIFIED BY` on
//! MySQL and MariaDB. A reset doesn't need the current password, so a retry can resend the same
//! one. `verify` opens a fresh connection as the rotated account with the new password.
//! `terminate_sessions` ends the account's other sessions with `pg_terminate_backend` or `KILL`.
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
//! before writing reports the effect as unknown, and a permanent rejection is settled by logging
//! in as the account with the new password. Operator-facing behaviour is in the crate README.

mod failure;
mod mysql;
mod postgres;
mod settings;
mod tls;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use bitwarden_pam::RotationFailureCode;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use self::{
    mysql::MySqlDriver,
    postgres::PostgresDriver,
    settings::{Engine, Target, Tls},
};
use super::{Integration, IntegrationError, RotateContext, TargetEffect};
use crate::error::{Retry, SafeDetail};

/// The client crates set no overall timeout, so without these a server that stops answering would
/// hang the rotation.
struct Timeouts {
    connect: Duration,
    operation: Duration,
    close: Duration,
}

const TIMEOUTS: Timeouts = Timeouts {
    connect: Duration::from_secs(15),
    operation: Duration::from_secs(30),
    close: Duration::from_secs(5),
};

/// The engine-specific half of each [`Integration`] operation.
#[async_trait]
trait Driver: Send + Sync {
    /// Resets the account's password over an admin connection.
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

/// Targets whose last write got no answer, mapped to the start of the attempt that sent it, so a
/// later attempt doesn't inherit the entry.
#[derive(Debug, Default)]
struct UnsettledWrites(Mutex<HashMap<Uuid, DateTime<Utc>>>);

impl UnsettledWrites {
    fn contains(&self, ctx: &RotateContext) -> bool {
        self.lock().get(&ctx.target_system_id) == Some(&ctx.rotation_started_at)
    }

    fn record(&self, ctx: &RotateContext, outcome: &Result<(), IntegrationError>) {
        let mut writes = self.lock();
        match outcome {
            Err(err) if err.effect == TargetEffect::Unknown => {
                writes.insert(ctx.target_system_id, ctx.rotation_started_at);
            }
            _ => {
                writes.remove(&ctx.target_system_id);
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Uuid, DateTime<Utc>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The [`Integration`] for database targets.
pub(crate) struct DatabaseIntegration {
    postgres: Arc<dyn Driver>,
    mysql: Arc<dyn Driver>,
    unsettled_writes: UnsettledWrites,
}

impl std::fmt::Debug for DatabaseIntegration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseIntegration")
            .finish_non_exhaustive()
    }
}

impl DatabaseIntegration {
    pub(crate) fn new() -> Self {
        Self::with_drivers(Arc::new(PostgresDriver), Arc::new(MySqlDriver))
    }

    fn with_drivers(postgres: Arc<dyn Driver>, mysql: Arc<dyn Driver>) -> Self {
        Self {
            postgres,
            mysql,
            unsettled_writes: UnsettledWrites::default(),
        }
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

/// What a login with the new password says about an earlier write that got no answer. Only a
/// refused login proves the write didn't land; any other failure says nothing.
fn effect_from_probe(probe: &Result<(), IntegrationError>) -> TargetEffect {
    match probe {
        Ok(()) => TargetEffect::Applied,
        Err(err) if err.code == RotationFailureCode::VerificationFailed => TargetEffect::NotApplied,
        Err(_) => TargetEffect::Unknown,
    }
}

#[async_trait]
impl Integration for DatabaseIntegration {
    async fn rotate(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        let earlier_write_unsettled = self.unsettled_writes.contains(ctx);
        let target = match Target::resolve(&ctx.creds) {
            Ok(target) => target,
            Err(mut err) => {
                // No statement goes out on this try, but an earlier write may have landed, and
                // that record must outlive the failed try.
                if earlier_write_unsettled && err.effect == TargetEffect::NotApplied {
                    err.effect = TargetEffect::Unknown;
                }
                return Err(err);
            }
        };
        if target.tls == Tls::Disabled {
            tracing::warn!(target_system_id = %ctx.target_system_id, "database target has TLS disabled");
        }
        let driver = self.driver(target.engine);

        let mut written = driver
            .reset_password(&target, &ctx.account_identity, &ctx.new_password)
            .await;
        if let Err(err) = &mut written
            && earlier_write_unsettled
            && err.effect == TargetEffect::NotApplied
        {
            // This try changed nothing, but the earlier write may have landed. Only a permanent
            // rejection is worth a login, since the same try would fail the same way, and a
            // failed login can count towards an account lockout.
            err.effect = match err.retry {
                Retry::Permanent => effect_from_probe(
                    &driver
                        .verify_login(&target, &ctx.account_identity, &ctx.new_password)
                        .await,
                ),
                Retry::Transient => TargetEffect::Unknown,
            };
        }
        self.unsettled_writes.record(ctx, &written);
        written
    }

    async fn verify(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        // A login with the new password can't be stale, unlike a metadata read.
        let target = Target::resolve(&ctx.creds).map_err(as_applied)?;
        self.driver(target.engine)
            .verify_login(&target, &ctx.account_identity, &ctx.new_password)
            .await
    }

    async fn terminate_sessions(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        let target = Target::resolve(&ctx.creds).map_err(as_applied)?;
        self.driver(target.engine)
            .terminate_sessions(&target, &ctx.account_identity)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    #[tokio::test]
    async fn a_rejection_after_an_unanswered_write_is_settled_by_a_login() {
        for (login, expected) in [
            (Ok(()), TargetEffect::Applied),
            (Err(refused_login()), TargetEffect::NotApplied),
            (Err(unanswered()), TargetEffect::Unknown),
        ] {
            let pg = FakeDriver::new(vec![Err(unanswered()), Err(rejected())], vec![login]);
            let my = FakeDriver::new(vec![], vec![]);
            let integration = integration(&pg, &my);
            let ctx = ctx("postgres");

            let first = integration.rotate(&ctx).await.expect_err("unanswered");
            assert_eq!(first.effect, TargetEffect::Unknown);
            let second = integration.rotate(&ctx).await.expect_err("rejected");
            assert_eq!(second.effect, expected);
            assert_eq!(pg.logins.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn unresolvable_credentials_after_an_unanswered_write_are_unknown() {
        let pg = FakeDriver::new(vec![Err(unanswered())], vec![]);
        let my = FakeDriver::new(vec![], vec![]);
        let integration = integration(&pg, &my);
        let good = ctx("postgres");
        let mut broken = ctx("postgres");
        broken.creds = ResolvedCredentials::new();
        broken.rotation_started_at = good.rotation_started_at;

        integration.rotate(&good).await.expect_err("unanswered");
        let second = integration.rotate(&broken).await.expect_err("no creds");
        assert_eq!(second.code, RotationFailureCode::CredentialsUnresolved);
        assert_eq!(second.effect, TargetEffect::Unknown);
        assert!(integration.unsettled_writes.contains(&good));
        assert_eq!(pg.resets.load(Ordering::SeqCst), 1);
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
        assert!(integration.unsettled_writes.contains(&ctx));
        integration.rotate(&ctx).await.unwrap();
        assert!(!integration.unsettled_writes.contains(&ctx));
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

/// Rotations against a running server. Every test is `#[ignore]`d; see the crate README for the
/// variables and the command.
#[cfg(test)]
mod live_tests;
