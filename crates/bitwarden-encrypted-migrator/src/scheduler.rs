//! Schedules the background migrations of each user.

use std::{
    sync::{Arc, RwLock, Weak},
    time::Duration,
};

use bitwarden_core::{
    Client, UserId, client::internal::InternalClient, key_management::SymmetricKeySlotId,
};
use bitwarden_threading::cancellation_token::CancellationToken;
use tracing::error;

use crate::{
    migrations,
    runner::{DynEncryptedMigration, run_migrations},
    user_run_states::UserRunStates,
};

/// Gives the data of the unlock or the sync time to reach state before the run.
const TRIGGER_DELAY: Duration = Duration::from_secs(5);

/// Global to the process, not per [`Client`], so that a user's runs do not overlap when the host
/// has more than one client for the user, for example after it replaces the client.
///
/// `None` until the first client is set up.
static SCHEDULER: RwLock<Option<Arc<Scheduler>>> = RwLock::new(None);

/// Builds the default process-wide scheduler, unless a client or a test set one up before.
pub(crate) fn set_up_default() {
    SCHEDULER
        .write()
        .expect("RwLock is not poisoned")
        .get_or_insert_with(|| SchedulerBuilder::default().build());
}

/// Replaces the process-wide scheduler. With `None`, the next client that is set up builds the
/// default scheduler again.
pub(crate) fn replace(scheduler: Option<Arc<Scheduler>>) {
    *SCHEDULER.write().expect("RwLock is not poisoned") = scheduler;
}

/// Schedules the background migrations of the client's user on the process-wide scheduler.
/// Before a client is set up, logs an error and schedules nothing.
pub(crate) fn trigger(client: &Client) {
    let scheduler = SCHEDULER.read().expect("RwLock is not poisoned").clone();
    match scheduler {
        Some(scheduler) => scheduler.trigger(client),
        None => error!(
            "The encrypted migrations could not be scheduled, because no client set up the encrypted migrator"
        ),
    }
}

type MakeMigrations = dyn Fn(&Client) -> Vec<Box<dyn DynEncryptedMigration>> + Send + Sync;

/// Builds a [`Scheduler`]. The default runs every migration, [`TRIGGER_DELAY`] after the last
/// trigger.
pub(crate) struct SchedulerBuilder {
    make_migrations: Box<MakeMigrations>,
    trigger_delay: Duration,
}

impl Default for SchedulerBuilder {
    fn default() -> Self {
        Self {
            make_migrations: Box::new(migrations::all),
            trigger_delay: TRIGGER_DELAY,
        }
    }
}

impl SchedulerBuilder {
    /// Creates the migrations of each run from the client of the run.
    pub(crate) fn migrations(
        mut self,
        make_migrations: impl Fn(&Client) -> Vec<Box<dyn DynEncryptedMigration>> + Send + Sync + 'static,
    ) -> Self {
        self.make_migrations = Box::new(make_migrations);
        self
    }

    pub(crate) fn trigger_delay(mut self, trigger_delay: Duration) -> Self {
        self.trigger_delay = trigger_delay;
        self
    }

    pub(crate) fn build(self) -> Arc<Scheduler> {
        Arc::new(Scheduler {
            user_run_states: UserRunStates::default(),
            make_migrations: self.make_migrations,
            trigger_delay: self.trigger_delay,
        })
    }
}

pub(crate) struct Scheduler {
    user_run_states: UserRunStates,
    make_migrations: Box<MakeMigrations>,
    trigger_delay: Duration,
}

impl Scheduler {
    fn trigger(self: &Arc<Self>, client: &Client) {
        let Some(user_id) = client.internal.get_user_id() else {
            return;
        };
        let client = Arc::downgrade(&client.internal);
        if let Some(token) = self.user_run_states.try_schedule(user_id, &client) {
            self.spawn_delayed_run(client, user_id, token);
        }
    }

    /// Spawns a task that runs the migrations after the trigger delay.
    ///
    /// The task holds only a weak reference while it waits, so it does not keep a dropped client
    /// and its keys in memory.
    fn spawn_delayed_run(
        self: &Arc<Self>,
        client: Weak<InternalClient>,
        user_id: UserId,
        token: CancellationToken,
    ) {
        let scheduler = Arc::clone(self);
        bitwarden_threading::spawn(async move {
            if !wait_unless_replaced(&token, scheduler.trigger_delay).await {
                return;
            }
            let Some(client) = upgrade_if_unlocked(&client).await else {
                // The next unlock or sync schedules a new run.
                scheduler.user_run_states.remove(user_id, &token);
                return;
            };
            // At this point, a newer trigger might have replaced this schedule.
            let Some(_run) = scheduler.try_start_run(user_id, &token) else {
                return;
            };
            run_migrations(&(scheduler.make_migrations)(&client)).await;
        });
    }

    /// Marks the user's run as in progress. Returns `None` if a newer trigger canceled `token`.
    fn try_start_run(
        self: &Arc<Self>,
        user_id: UserId,
        token: &CancellationToken,
    ) -> Option<RunInProgress> {
        self.user_run_states
            .try_mark_run_in_progress(user_id, token)
            .then(|| RunInProgress {
                scheduler: Arc::clone(self),
                user_id,
            })
    }
}

/// Ends the user's run when dropped, also when a migration panics. After a trigger during the
/// run, spawns the follow-up run, because a sync during the run can bring data that the run did
/// not see.
struct RunInProgress {
    scheduler: Arc<Scheduler>,
    user_id: UserId,
}

impl Drop for RunInProgress {
    fn drop(&mut self) {
        if let Some((follow_up, client)) = self.scheduler.user_run_states.finish_run(self.user_id) {
            self.scheduler
                .spawn_delayed_run(client, self.user_id, follow_up);
        }
    }
}

/// Waits for `delay`. Returns `false` if a newer trigger cancels `token` first.
async fn wait_unless_replaced(token: &CancellationToken, delay: Duration) -> bool {
    token
        .run_until_cancelled(bitwarden_threading::time::sleep(delay))
        .await
        .is_some()
}

/// Returns the client if it still exists and is unlocked.
async fn upgrade_if_unlocked(client: &Weak<InternalClient>) -> Option<Client> {
    let client = Client {
        internal: client.upgrade()?,
    };
    is_unlocked(&client).await.then_some(client)
}

/// Checks for the user key in the key store and, on WASM, in the client's state. The TypeScript
/// clients clear the user key from their state on lock, but do not clear the key store of an SDK
/// client that they no longer use.
async fn is_unlocked(client: &Client) -> bool {
    if !client
        .internal
        .get_key_store()
        .context()
        .has_symmetric_key(SymmetricKeySlotId::User)
    {
        return false;
    }

    #[cfg(feature = "wasm")]
    {
        let bridge = client.km_state_bridge();
        if bridge.is_bridge_registered() && bridge.get_user_key().await.is_none() {
            return false;
        }
    }

    true
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    };

    use bitwarden_core::key_management::state_bridge::test_support::InMemoryStateBridge;
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::*;
    use crate::{
        migration::MigrationNeed,
        runner::tests::{FakeMigration, FakeRun},
    };

    /// An unlocked client of a new user.
    pub(crate) async fn unlocked_client() -> (Client, UserId) {
        let client = Client::new(None);
        let user_id = UserId::new_v4();
        client
            .internal
            .init_user_id(user_id)
            .await
            .expect("the user ID is not set");
        #[allow(deprecated)]
        client
            .internal
            .get_key_store()
            .context_mut()
            .set_symmetric_key(
                SymmetricKeySlotId::User,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            )
            .expect("the context is mutable");
        (client, user_id)
    }

    /// An unlocked client of a new user, with the local user data key and the state bridge.
    pub(crate) async fn unlocked_client_with_state_bridge() -> (Client, UserId) {
        let (client, user_id) = unlocked_client().await;
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        #[expect(deprecated)]
        let user_key = {
            let mut ctx = client.internal.get_key_store().context_mut();
            ctx.set_symmetric_key(
                SymmetricKeySlotId::LocalUserData,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            )
            .expect("the context is mutable");
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .expect("the user key is in the context")
                .clone()
        };
        client.km_state_bridge().set_user_key(&user_key).await;
        (client, user_id)
    }

    /// Serializes the tests that read or replace the process-wide scheduler, because the tests of
    /// the crate run in parallel.
    static PROCESS_WIDE_SCHEDULER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Locks the process-wide scheduler for the test, and starts the test without one.
    pub(crate) async fn lock_process_wide_scheduler() -> tokio::sync::MutexGuard<'static, ()> {
        let guard = PROCESS_WIDE_SCHEDULER.lock().await;
        replace(None);
        guard
    }

    pub(crate) fn process_wide_scheduler() -> Option<Arc<Scheduler>> {
        SCHEDULER.read().expect("RwLock is not poisoned").clone()
    }

    /// The names of the migrations that `scheduler` runs for `client`.
    pub(crate) fn migration_names(scheduler: &Scheduler, client: &Client) -> Vec<&'static str> {
        (scheduler.make_migrations)(client)
            .iter()
            .map(|migration| migration.name())
            .collect()
    }

    /// Returns whether the process-wide scheduler has a scheduled or running run of the user.
    pub(crate) fn is_scheduled(user_id: UserId) -> bool {
        process_wide_scheduler()
            .is_some_and(|scheduler| scheduler.user_run_states.contains(user_id))
    }

    /// A scheduler with one fake migration, and the number of its runs.
    fn fake_scheduler() -> (Arc<Scheduler>, Arc<AtomicUsize>) {
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_in_migration = Arc::clone(&runs);
        let run: FakeRun = Arc::new(move || {
            runs_in_migration.fetch_add(1, Ordering::SeqCst);
        });
        let scheduler = SchedulerBuilder::default()
            .migrations(move |_| {
                vec![Box::new(FakeMigration {
                    need: MigrationNeed::Needed,
                    run: Arc::clone(&run),
                })]
            })
            .build();
        (scheduler, runs)
    }

    /// Paused time advances only when every task is idle, so the tasks that wake within `delay`
    /// finish before this returns.
    async fn wait_past(delay: Duration) {
        tokio::time::sleep(delay + Duration::from_secs(1)).await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_trigger_runs_once_after_the_trigger_delay_and_removes_the_entry() {
        let (client, user_id) = unlocked_client().await;
        let (scheduler, runs) = fake_scheduler();

        scheduler.trigger(&client);
        wait_past(TRIGGER_DELAY).await;
        wait_past(Duration::from_secs(24 * 60 * 60)).await;

        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert!(!scheduler.user_run_states.contains(user_id));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_trigger_during_the_trigger_delay_runs_once() {
        let (client, _) = unlocked_client().await;
        let (scheduler, runs) = fake_scheduler();

        scheduler.trigger(&client);
        tokio::time::sleep(TRIGGER_DELAY / 2).await;
        scheduler.trigger(&client);
        wait_past(TRIGGER_DELAY).await;

        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_trigger_without_a_user_id_schedules_nothing() {
        let client = Client::new(None);
        let (scheduler, runs) = fake_scheduler();

        scheduler.trigger(&client);
        wait_past(TRIGGER_DELAY).await;

        assert_eq!(runs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_locked_client_removes_the_entry_without_a_run() {
        let (client, user_id) = unlocked_client().await;
        let (scheduler, runs) = fake_scheduler();
        scheduler.trigger(&client);
        client.internal.get_key_store().clear();

        wait_past(TRIGGER_DELAY).await;

        assert_eq!(runs.load(Ordering::SeqCst), 0);
        assert!(!scheduler.user_run_states.contains(user_id));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_dropped_client_removes_the_entry_without_a_run() {
        let (client, user_id) = unlocked_client().await;
        let (scheduler, runs) = fake_scheduler();
        scheduler.trigger(&client);
        drop(client);

        wait_past(TRIGGER_DELAY).await;

        assert_eq!(runs.load(Ordering::SeqCst), 0);
        assert!(!scheduler.user_run_states.contains(user_id));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_trigger_during_a_run_runs_again_after_the_trigger_delay() {
        let (client, user_id) = unlocked_client().await;
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_in_migration = Arc::clone(&runs);
        // The first run triggers the scheduler that runs it.
        let this_scheduler = Arc::new(OnceLock::<Weak<Scheduler>>::new());
        let this_scheduler_in_migrations = Arc::clone(&this_scheduler);
        let scheduler = SchedulerBuilder::default()
            .migrations(move |client| {
                let this_scheduler = Arc::clone(&this_scheduler_in_migrations);
                let client = client.clone();
                let runs = Arc::clone(&runs_in_migration);
                let run: FakeRun = Arc::new(move || {
                    if runs.fetch_add(1, Ordering::SeqCst) == 0 {
                        this_scheduler
                            .get()
                            .and_then(Weak::upgrade)
                            .expect("the test holds the scheduler")
                            .trigger(&client);
                    }
                });
                vec![Box::new(FakeMigration {
                    need: MigrationNeed::Needed,
                    run,
                })]
            })
            .build();
        this_scheduler
            .set(Arc::downgrade(&scheduler))
            .expect("the cell is empty");

        scheduler.trigger(&client);
        wait_past(TRIGGER_DELAY).await;
        let runs_before_the_follow_up_delay = runs.load(Ordering::SeqCst);
        wait_past(TRIGGER_DELAY).await;

        assert_eq!(runs_before_the_follow_up_delay, 1);
        assert_eq!(runs.load(Ordering::SeqCst), 2);
        assert!(!scheduler.user_run_states.contains(user_id));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_trigger_after_a_run_runs_again() {
        let (client, _) = unlocked_client().await;
        let (scheduler, runs) = fake_scheduler();

        scheduler.trigger(&client);
        wait_past(TRIGGER_DELAY).await;
        scheduler.trigger(&client);
        wait_past(TRIGGER_DELAY).await;

        assert_eq!(runs.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_trigger_after_a_run_that_panicked_runs_again_and_removes_the_entry() {
        let (client, user_id) = unlocked_client().await;
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_in_migration = Arc::clone(&runs);
        let run: FakeRun = Arc::new(move || {
            if runs_in_migration.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("the first run panics");
            }
        });
        let scheduler = SchedulerBuilder::default()
            .migrations(move |_| {
                vec![Box::new(FakeMigration {
                    need: MigrationNeed::Needed,
                    run: Arc::clone(&run),
                })]
            })
            .build();

        scheduler.trigger(&client);
        wait_past(TRIGGER_DELAY).await;
        scheduler.trigger(&client);
        wait_past(TRIGGER_DELAY).await;

        assert_eq!(runs.load(Ordering::SeqCst), 2);
        assert!(!scheduler.user_run_states.contains(user_id));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_trigger_runs_after_the_trigger_delay_of_the_builder() {
        let (client, _) = unlocked_client().await;
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_in_migration = Arc::clone(&runs);
        let run: FakeRun = Arc::new(move || {
            runs_in_migration.fetch_add(1, Ordering::SeqCst);
        });
        let scheduler = SchedulerBuilder::default()
            .migrations(move |_| {
                vec![Box::new(FakeMigration {
                    need: MigrationNeed::Needed,
                    run: Arc::clone(&run),
                })]
            })
            .trigger_delay(Duration::from_secs(1))
            .build();

        scheduler.trigger(&client);
        wait_past(Duration::from_secs(1)).await;

        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_trigger_before_a_client_is_set_up_schedules_nothing() {
        let _lock = lock_process_wide_scheduler().await;
        let (client, user_id) = unlocked_client().await;

        trigger(&client);

        assert!(!is_scheduled(user_id));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_trigger_after_set_up_default_schedules_on_the_process_wide_scheduler() {
        let _lock = lock_process_wide_scheduler().await;
        let (client, user_id) = unlocked_client().await;
        set_up_default();

        trigger(&client);

        assert!(is_scheduled(user_id));
    }

    #[tokio::test]
    async fn test_set_up_default_keeps_a_scheduler_that_was_set_up_before() {
        let _lock = lock_process_wide_scheduler().await;
        let (scheduler, _) = fake_scheduler();
        replace(Some(Arc::clone(&scheduler)));

        set_up_default();

        let process_wide = process_wide_scheduler().expect("a scheduler is set up");
        assert!(Arc::ptr_eq(&process_wide, &scheduler));
    }

    #[tokio::test]
    async fn test_replace_with_none_removes_the_process_wide_scheduler() {
        let _lock = lock_process_wide_scheduler().await;
        set_up_default();

        replace(None);

        assert!(process_wide_scheduler().is_none());
    }
}
