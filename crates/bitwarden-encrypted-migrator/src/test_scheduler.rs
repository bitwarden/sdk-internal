//! Lets e2e tests choose the migrations and the trigger delay of the process-wide scheduler.

use std::{sync::Arc, time::Duration};

use bitwarden_sensitive_value::MasterPassword;
use bitwarden_threading::BoxMaybeSendFuture;

use crate::{
    migration::{EncryptedMigration, MigrationNeed},
    scheduler::{self, SchedulerBuilder},
};

/// The run of the test migration.
pub type TestMigrationRun = Arc<dyn Fn() -> BoxMaybeSendFuture<'static, ()> + Send + Sync>;

/// A migration that every account needs, and that runs [`TestMigrationRun`].
struct TestMigration {
    run: TestMigrationRun,
}

impl EncryptedMigration for TestMigration {
    const NAME: &'static str = "test";

    async fn needs_migration(&self) -> MigrationNeed {
        MigrationNeed::Needed
    }

    async fn run(&self, _master_password: Option<&MasterPassword>) {
        (self.run)().await;
    }
}

/// Replaces the process-wide scheduler with one that runs `trigger_delay` after the last trigger.
/// It runs only `run`, or every migration when `run` is `None`. Runs that the replaced scheduler
/// scheduled or started still run.
pub fn set_test_scheduler(run: Option<TestMigrationRun>, trigger_delay: Duration) {
    let mut builder = SchedulerBuilder::default().trigger_delay(trigger_delay);
    if let Some(run) = run {
        builder = builder.migrations(move |_| {
            vec![Box::new(TestMigration {
                run: Arc::clone(&run),
            })]
        });
    }
    scheduler::replace(Some(builder.build()));
}

/// Removes the process-wide scheduler. The next client that is set up builds the default
/// scheduler again.
pub fn reset_test_scheduler() {
    scheduler::replace(None);
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::scheduler::{
        self,
        tests::{
            lock_process_wide_scheduler, migration_names, process_wide_scheduler, unlocked_client,
        },
    };

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_set_test_scheduler_runs_the_test_migration_after_the_trigger_delay() {
        let _lock = lock_process_wide_scheduler().await;
        let (client, _) = unlocked_client().await;
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_in_migration = Arc::clone(&runs);
        set_test_scheduler(
            Some(Arc::new(move || {
                runs_in_migration.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {})
            })),
            Duration::from_millis(100),
        );

        scheduler::trigger(&client);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let runs_before_the_trigger_delay = runs.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert_eq!(runs_before_the_trigger_delay, 0);
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_set_test_scheduler_without_a_run_runs_every_migration() {
        let _lock = lock_process_wide_scheduler().await;
        let (client, _) = unlocked_client().await;

        set_test_scheduler(None, Duration::ZERO);

        let scheduler = process_wide_scheduler().expect("a scheduler is set up");
        let every_migration: Vec<_> = crate::migrations::all(&client)
            .iter()
            .map(|migration| migration.name())
            .collect();
        assert_eq!(migration_names(&scheduler, &client), every_migration);
    }

    #[tokio::test]
    async fn test_reset_test_scheduler_removes_the_process_wide_scheduler() {
        let _lock = lock_process_wide_scheduler().await;
        set_test_scheduler(None, Duration::ZERO);

        reset_test_scheduler();

        assert!(process_wide_scheduler().is_none());
    }
}
