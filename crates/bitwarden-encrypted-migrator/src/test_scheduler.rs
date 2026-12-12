//! Lets e2e tests choose the migrations and the trigger delay of the process-wide scheduler.

use std::{sync::Arc, time::Duration};

use bitwarden_local_account_settings::{LocalAccountSettingsClient, LocalAccountSettingsClientExt};
use bitwarden_sensitive_value::MasterPassword;
use bitwarden_threading::BoxMaybeSendFuture;

use crate::{
    migration::{EncryptedMigration, MigrationNeed},
    scheduler::{self, SchedulerBuilder},
};

/// Checks whether the account needs the test migration. [`MigrationNeed::NeedsMasterPassword`]
/// means that the account needs the migration, and the migration needs the master password.
pub type TestMigrationNeedsMigration =
    Arc<dyn Fn() -> BoxMaybeSendFuture<'static, MigrationNeed> + Send + Sync>;

/// Runs the test migration, with the master password from the local account settings.
pub type TestMigrationRun =
    Arc<dyn Fn(Option<&MasterPassword>) -> BoxMaybeSendFuture<'static, ()> + Send + Sync>;

/// A migration that a test implements.
#[derive(Clone)]
pub struct TestMigration {
    /// Runs before each run of the migration.
    pub needs_migration: TestMigrationNeedsMigration,
    /// Runs when `needs_migration` allows it.
    pub run: TestMigrationRun,
}

/// Runs a [`TestMigration`] with the local account settings of the client of the run.
struct ClientTestMigration {
    migration: TestMigration,
    local_account_settings: LocalAccountSettingsClient,
}

impl ClientTestMigration {
    async fn master_password(&self) -> Option<MasterPassword> {
        self.local_account_settings.get().await?.master_password
    }
}

impl EncryptedMigration for ClientTestMigration {
    const NAME: &'static str = "test";

    async fn needs_migration(&self) -> MigrationNeed {
        match (self.migration.needs_migration)().await {
            MigrationNeed::NeedsMasterPassword if self.master_password().await.is_some() => {
                MigrationNeed::Needed
            }
            need => need,
        }
    }

    async fn run(&self) {
        let master_password = self.master_password().await;
        (self.migration.run)(master_password.as_ref()).await;
    }
}

/// Replaces the process-wide scheduler with one that runs `trigger_delay` after the last trigger.
/// It runs only `migration`, or every migration when `migration` is `None`. Runs that the replaced
/// scheduler scheduled or started still run.
pub fn set_test_scheduler(migration: Option<TestMigration>, trigger_delay: Duration) {
    let mut builder = SchedulerBuilder::default().trigger_delay(trigger_delay);
    if let Some(migration) = migration {
        builder = builder.migrations(move |client| {
            vec![Box::new(ClientTestMigration {
                migration: migration.clone(),
                local_account_settings: client.local_account_settings(),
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
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use bitwarden_sensitive_value::ExposeSensitive;

    use super::*;
    use crate::scheduler::{
        self,
        tests::{
            lock_process_wide_scheduler, migration_names, process_wide_scheduler, unlocked_client,
            unlocked_client_with_state_bridge,
        },
    };

    /// A test migration with `need`, and the number of its runs.
    fn counting_migration(need: MigrationNeed) -> (TestMigration, Arc<AtomicUsize>) {
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_in_migration = Arc::clone(&runs);
        let migration = TestMigration {
            needs_migration: Arc::new(move || Box::pin(async move { need })),
            run: Arc::new(move |_| {
                runs_in_migration.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {})
            }),
        };
        (migration, runs)
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_set_test_scheduler_runs_the_test_migration_after_the_trigger_delay() {
        let _lock = lock_process_wide_scheduler().await;
        let (client, _) = unlocked_client().await;
        let (migration, runs) = counting_migration(MigrationNeed::Needed);
        set_test_scheduler(Some(migration), Duration::from_millis(100));

        scheduler::trigger(&client);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let runs_before_the_trigger_delay = runs.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert_eq!(runs_before_the_trigger_delay, 0);
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_set_test_scheduler_does_not_run_a_test_migration_that_is_not_needed() {
        let _lock = lock_process_wide_scheduler().await;
        let (client, _) = unlocked_client().await;
        let (migration, runs) = counting_migration(MigrationNeed::NotNeeded);
        set_test_scheduler(Some(migration), Duration::from_millis(100));

        scheduler::trigger(&client);
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(runs.load(Ordering::SeqCst), 0);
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

    /// A test migration that needs the master password, and the master password of each run.
    fn master_password_migration() -> (TestMigration, Arc<Mutex<Vec<Option<String>>>>) {
        let master_passwords = Arc::new(Mutex::new(Vec::new()));
        let master_passwords_in_migration = Arc::clone(&master_passwords);
        let migration = TestMigration {
            needs_migration: Arc::new(|| Box::pin(async { MigrationNeed::NeedsMasterPassword })),
            run: Arc::new(move |master_password| {
                master_passwords_in_migration
                    .lock()
                    .expect("Mutex is not poisoned")
                    // EXPOSE: The test compares the master password that the migration gets.
                    .push(master_password.map(|password| password.expose().clone()));
                Box::pin(async {})
            }),
        };
        (migration, master_passwords)
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_set_test_scheduler_runs_a_test_migration_that_needs_the_master_password_with_the_stored_master_password()
     {
        let _lock = lock_process_wide_scheduler().await;
        let (client, _) = unlocked_client_with_state_bridge().await;
        client
            .local_account_settings()
            .update(|settings| {
                settings.master_password = Some(MasterPassword::from("master password"))
            })
            .await
            .expect("the local user data key is in the context");
        let (migration, master_passwords) = master_password_migration();
        set_test_scheduler(Some(migration), Duration::from_millis(100));

        scheduler::trigger(&client);
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            *master_passwords.lock().expect("Mutex is not poisoned"),
            [Some("master password".to_string())]
        );
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_set_test_scheduler_does_not_run_a_test_migration_that_needs_the_master_password_without_a_stored_master_password()
     {
        let _lock = lock_process_wide_scheduler().await;
        let (client, _) = unlocked_client_with_state_bridge().await;
        let (migration, master_passwords) = master_password_migration();
        set_test_scheduler(Some(migration), Duration::from_millis(100));

        scheduler::trigger(&client);
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert!(
            master_passwords
                .lock()
                .expect("Mutex is not poisoned")
                .is_empty()
        );
    }
}
