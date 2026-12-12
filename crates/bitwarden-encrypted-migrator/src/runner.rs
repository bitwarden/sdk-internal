//! Runs a list of encrypted migrations of different types.

use bitwarden_threading::BoxMaybeSendFuture;
use tracing::{Instrument, info, info_span};

use crate::migration::{EncryptedMigration, MigrationNeed};

/// An [`EncryptedMigration`] behind a trait object, so that one list can hold migrations of
/// different types.
pub(crate) trait DynEncryptedMigration: Send + Sync {
    fn name(&self) -> &'static str;

    fn needs_migration(&self) -> BoxMaybeSendFuture<'_, MigrationNeed>;

    fn run(&self) -> BoxMaybeSendFuture<'_, ()>;
}

impl<M: EncryptedMigration> DynEncryptedMigration for M {
    fn name(&self) -> &'static str {
        M::NAME
    }

    fn needs_migration(&self) -> BoxMaybeSendFuture<'_, MigrationNeed> {
        Box::pin(EncryptedMigration::needs_migration(self))
    }

    fn run(&self) -> BoxMaybeSendFuture<'_, ()> {
        Box::pin(EncryptedMigration::run(self))
    }
}

/// Runs the migrations that the account needs, one after another, in registration order. Checks
/// each migration right before it runs, so that it sees the changes of the migrations before it.
pub(crate) async fn run_migrations(migrations: &[Box<dyn DynEncryptedMigration>]) {
    for migration in migrations {
        async {
            match migration.needs_migration().await {
                MigrationNeed::NotNeeded => {}
                MigrationNeed::Needed => migration.run().await,
                MigrationNeed::NeedsMasterPassword => {
                    info!("Skipped, because the migration needs the master password");
                }
            }
        }
        .instrument(info_span!("encrypted_migration", name = migration.name()))
        .await;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    pub(crate) type FakeRun = Arc<dyn Fn() + Send + Sync>;

    pub(crate) struct FakeMigration {
        pub(crate) need: MigrationNeed,
        pub(crate) run: FakeRun,
    }

    impl EncryptedMigration for FakeMigration {
        const NAME: &'static str = "fake";

        async fn needs_migration(&self) -> MigrationNeed {
            self.need
        }

        async fn run(&self) {
            (self.run)()
        }
    }

    type RunLog = Arc<Mutex<Vec<&'static str>>>;

    fn recording(
        name: &'static str,
        need: MigrationNeed,
        log: &RunLog,
    ) -> Box<dyn DynEncryptedMigration> {
        let log = Arc::clone(log);
        Box::new(FakeMigration {
            need,
            run: Arc::new(move || log.lock().expect("Mutex is not poisoned").push(name)),
        })
    }

    fn runs(log: &RunLog) -> Vec<&'static str> {
        log.lock().expect("Mutex is not poisoned").clone()
    }

    #[tokio::test]
    async fn test_run_migrations_runs_each_migration_once_in_registration_order() {
        let log = RunLog::default();
        let migrations = [
            recording("first", MigrationNeed::Needed, &log),
            recording("second", MigrationNeed::Needed, &log),
        ];

        run_migrations(&migrations).await;

        assert_eq!(runs(&log), ["first", "second"]);
    }

    #[tokio::test]
    async fn test_run_migrations_skips_a_migration_that_is_not_needed() {
        let log = RunLog::default();
        let migrations = [
            recording("not_needed", MigrationNeed::NotNeeded, &log),
            recording("needed", MigrationNeed::Needed, &log),
        ];

        run_migrations(&migrations).await;

        assert_eq!(runs(&log), ["needed"]);
    }

    #[tokio::test]
    async fn test_run_migrations_skips_a_migration_that_needs_the_master_password() {
        let log = RunLog::default();
        let migrations = [
            recording("master_password", MigrationNeed::NeedsMasterPassword, &log),
            recording("needed", MigrationNeed::Needed, &log),
        ];

        run_migrations(&migrations).await;

        assert_eq!(runs(&log), ["needed"]);
    }
}
