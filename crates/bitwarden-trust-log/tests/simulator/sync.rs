//! Several devices of one account, each with its own storage, syncing through one server.

use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicI64, Ordering},
};

use bitwarden_trust_log::protocol::{
    Suite,
    log::{
        ActorId, ActorKind, AddKeyBody, Anchor, KeyScope, Message, Registry, Replay,
        VerifyErrorReason, Visibility,
    },
    sync::{
        FetchRequest, Outbox, Reader, RemoteError, SessionError, StorageError, StorageRepository,
        SubmitOutcome, SyncError, SyncRemote,
    },
};
use chrono::{DateTime, Utc};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;
use uuid::Uuid;

use crate::{
    common::{
        Draft, EncodedLink, Fetched, ServedLog, StoredLog, Submission, SyncEngine, Synced,
        TrustLog,
        suite::{TestKey, TestSuite},
    },
    server::{Request, Server},
    wire::{Outer, outer_hash},
    world::{SET_FLAG, now, registry},
};

mod byzantine;
mod hostile;

/// The positions of the keys in [`Account::keys`].
const FIRST_KEY: usize = 0;
const SECOND_KEY: usize = 1;
const ACTOR: ActorId = ActorId {
    kind: ActorKind::User,
    id: Uuid::from_u128(1),
};

/// How the server answers submissions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Behavior {
    #[default]
    Honest,
    /// Reports a conflict, but does not store the link and its position is free.
    FalseConflict,
    /// Stores the link, but reports a conflict, like a request that was sent twice.
    Repeated,
    Rejecting,
    /// Stores the link, but refuses it.
    StoreButReject,
    /// Reports that the link is on the log, but does not store it.
    FalseAccept,
    /// Reports a conflict, and hides the last link from then on.
    HideHead,
}

/// Whether a failing operation takes effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Effect {
    Lost,
    Applied,
}

/// Fails chosen operations of one device.
#[derive(Default)]
struct Faults {
    operations: usize,
    fail_at: Option<(usize, Effect)>,
    random: Option<(ChaCha8Rng, f64)>,
}

impl Faults {
    fn next(&mut self) -> Option<Effect> {
        let operation = self.operations;
        self.operations += 1;

        if let Some((rng, probability)) = &mut self.random
            && rng.random_bool(*probability)
        {
            let is_applied = rng.random_bool(0.5);
            return Some(if is_applied {
                Effect::Applied
            } else {
                Effect::Lost
            });
        }

        self.fail_at
            .filter(|(fail_at, _)| *fail_at == operation)
            .map(|(_, effect)| effect)
    }
}

#[derive(Default)]
struct Shared<T>(Arc<Mutex<T>>);

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Shared<T> {
    fn get(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
}

/// Counts the milliseconds since [`now`]. Advances by `step` whenever it is read.
#[derive(Clone)]
struct Clock {
    elapsed: Arc<AtomicI64>,
    step: i64,
}

impl Clock {
    fn new(step: i64) -> Self {
        Self {
            elapsed: Arc::default(),
            step,
        }
    }

    fn read(&self) -> DateTime<Utc> {
        let elapsed = self.elapsed.fetch_add(self.step, Ordering::Relaxed);
        now() + chrono::Duration::milliseconds(elapsed)
    }
}

/// Runs an operation, which fails if the device's faults say so.
async fn attempt<T>(faults: &Shared<Faults>, operation: impl FnOnce() -> T) -> Result<T, String> {
    // Lets the other devices run.
    tokio::task::yield_now().await;

    let fault = faults.get().next();
    match fault {
        None => Ok(operation()),
        Some(Effect::Lost) => Err("lost".to_string()),
        Some(Effect::Applied) => {
            operation();
            Err("applied".to_string())
        }
    }
}

#[derive(Default)]
struct Backend {
    server: Server,
    behavior: Behavior,
    submissions: Vec<Submission>,
}

impl Backend {
    fn serve(&self, replay: &Replay) -> ServedLog {
        if self.server.links.is_empty() {
            return ServedLog::default();
        }

        let request = match replay {
            Replay::Full => Request::Full,
            Replay::Sparse { types } => Request::Sparse(types.clone()),
        };
        ServedLog {
            links: self.server.serve(&request, Visibility::Private),
            keys: self.server.keys.iter().map(TestSuite::encode_key).collect(),
        }
    }

    fn submit(&mut self, submission: &Submission) -> SubmitOutcome {
        self.submissions.push(submission.clone());

        match self.behavior {
            Behavior::Honest => self.store(submission),
            Behavior::FalseConflict => SubmitOutcome::Conflict,
            Behavior::Repeated => {
                self.store(submission);
                SubmitOutcome::Conflict
            }
            Behavior::Rejecting => SubmitOutcome::Rejected,
            Behavior::StoreButReject => {
                self.store(submission);
                SubmitOutcome::Rejected
            }
            Behavior::FalseAccept => SubmitOutcome::Accepted,
            Behavior::HideHead => {
                self.server.links.pop();
                SubmitOutcome::Conflict
            }
        }
    }

    fn store(&mut self, submission: &Submission) -> SubmitOutcome {
        let outer = Outer::parse(&submission.link.outer);
        let previous = self
            .server
            .links
            .last()
            .map_or([0; 32], |link| outer_hash(&link.outer));
        let is_next =
            outer.sequence == self.server.links.len() as u64 && outer.previous == previous;
        if !is_next {
            return SubmitOutcome::Conflict;
        }

        self.server.links.push(submission.link.clone());
        let new_key = submission.new_key.as_ref();
        self.server
            .keys
            .extend(new_key.map(|key| TestSuite::decode_key(key).unwrap()));
        SubmitOutcome::Accepted
    }
}

struct SimRemote {
    backend: Shared<Backend>,
    faults: Shared<Faults>,
}

#[async_trait::async_trait]
impl SyncRemote<TestSuite> for SimRemote {
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, RemoteError> {
        assert_eq!(request.actor, ACTOR);
        attempt(&self.faults, || Fetched {
            log: self.backend.get().serve(&request.replay),
            proof: None,
        })
        .await
        .map_err(RemoteError::new)
    }

    async fn submit(
        &self,
        actor: ActorId,
        submission: &Submission,
    ) -> Result<SubmitOutcome, RemoteError> {
        assert_eq!(actor, ACTOR);
        attempt(&self.faults, || self.backend.get().submit(submission))
            .await
            .map_err(RemoteError::new)
    }
}

struct SimStorage {
    log: Shared<Option<StoredLog>>,
    faults: Shared<Faults>,
}

#[async_trait::async_trait]
impl StorageRepository<TestSuite> for SimStorage {
    async fn load(&self, _: ActorId) -> Result<Option<StoredLog>, StorageError> {
        attempt(&self.faults, || self.log.get().clone())
            .await
            .map_err(StorageError::new)
    }

    async fn save(&self, _: ActorId, log: &StoredLog) -> Result<(), StorageError> {
        attempt(&self.faults, || *self.log.get() = Some(log.clone()))
            .await
            .map_err(StorageError::new)
    }
}

struct Device {
    engine: SyncEngine<SimRemote, SimStorage>,
    storage: Shared<Option<StoredLog>>,
    faults: Shared<Faults>,
    keys: [TestKey; 2],
}

impl Device {
    async fn create(&self) -> Result<TrustLog, SyncError> {
        self.engine
            .append(ACTOR, Draft::Genesis, &self.keys[FIRST_KEY])
            .await
            .map(|appended| appended.log)
    }

    async fn append(&self, message: Message) -> Result<TrustLog, SyncError> {
        let draft = Draft::Message {
            message,
            new_key: None,
        };
        self.engine
            .append(ACTOR, draft, &self.keys[FIRST_KEY])
            .await
            .map(|appended| appended.log)
    }

    /// Reads the account's own log.
    async fn pull(&self) -> Result<Synced, SyncError> {
        self.pull_from(own_log(&self.keys)).await
    }

    async fn pull_from(&self, anchor: Anchor) -> Result<Synced, SyncError> {
        let reader = Reader {
            replay: Replay::Full,
            entitlement: Visibility::Private,
        };
        self.engine.pull(ACTOR, reader, anchor).await
    }

    fn pending(&self) -> Option<Submission> {
        self.storage.get().as_ref()?.pending.clone()
    }
}

/// Requires a link signed by the first key.
fn own_log(keys: &[TestKey; 2]) -> Anchor {
    Anchor::SignedBy(vec![keys[FIRST_KEY].thumbprint()])
}

struct Account {
    backend: Shared<Backend>,
    keys: [TestKey; 2],
    clock: Clock,
}

impl Account {
    fn new() -> Self {
        Self::with_keys([1, 2])
    }

    /// Creates an account with the keys that have these numbers.
    fn with_keys(numbers: [u32; 2]) -> Self {
        Self {
            backend: Shared::default(),
            keys: numbers.map(TestKey::new),
            clock: Clock::new(1),
        }
    }

    /// Creates an account with a log of one link.
    async fn with_log() -> Self {
        let account = Self::new();
        account.device().create().await.unwrap();
        account
    }

    fn device(&self) -> Device {
        self.restart(Shared::default())
    }

    /// Starts a device with the storage of an earlier one.
    fn restart(&self, storage: Shared<Option<StoredLog>>) -> Device {
        let faults = Shared::default();
        let remote = SimRemote {
            backend: self.backend.clone(),
            faults: faults.clone(),
        };
        let log = SimStorage {
            log: storage.clone(),
            faults: faults.clone(),
        };
        let clock = self.clock.clone();

        Device {
            engine: SyncEngine::new(remote, log, registry()).with_clock(move || clock.read()),
            storage,
            faults,
            keys: self.keys,
        }
    }

    fn links(&self) -> Vec<EncodedLink> {
        self.backend.get().server.links.clone()
    }

    /// Returns how often the message is on the server.
    async fn count(&self, message: &Message) -> usize {
        let log = self.device().pull().await.unwrap().log.unwrap();
        occurrences(&log, message)
    }
}

fn occurrences(log: &TrustLog, message: &Message) -> usize {
    log.messages()
        .iter()
        .filter(|(_, logged)| logged == message)
        .count()
}

fn flag(id: u8) -> Message {
    Message::Application {
        message_type: SET_FLAG,
        body: vec![id],
    }
}

fn session_error<T>(result: Result<T, SyncError>) -> SessionError {
    match result {
        Err(SyncError::Session(error)) => error,
        Err(error) => panic!("Unexpected error {error}"),
        Ok(_) => panic!("Unexpected success"),
    }
}

fn verify_reason<T>(result: Result<T, SyncError>) -> VerifyErrorReason {
    match session_error(result) {
        SessionError::Verify(error) => error.reason,
        error => panic!("Unexpected error {error}"),
    }
}

#[tokio::test]
async fn devices_converge() {
    let account = Account::new();
    let (first, second) = (account.device(), account.device());
    assert_eq!(second.pull().await.unwrap().log, None);

    first.create().await.unwrap();
    second.append(flag(1)).await.unwrap();
    let appended = first.append(flag(2)).await.unwrap();

    let pulled = second.pull().await.unwrap();
    assert_eq!(pulled.outbox, Outbox::Empty);
    assert_eq!(pulled.log.as_ref().unwrap().head(), appended.head());
    assert_eq!(second.engine.stored(ACTOR).await.unwrap(), pulled.log);
}

#[tokio::test]
async fn stored_without_server() {
    let account = Account::with_log().await;
    let device = account.device();
    assert_eq!(device.engine.stored(ACTOR).await.unwrap(), None);

    let log = device.pull().await.unwrap().log;
    device.append(flag(1)).await.unwrap();
    account.backend.get().server = Server::default();

    let stored = device.engine.stored(ACTOR).await.unwrap().unwrap();
    assert_eq!(stored.keys(), log.unwrap().keys());
    assert_eq!(occurrences(&stored, &flag(1)), 1);
}

#[tokio::test]
async fn log_must_fit_the_draft() {
    let account = Account::new();
    let device = account.device();
    let result = device.append(flag(1)).await;
    assert_eq!(session_error(result), SessionError::LogMissing);

    device.create().await.unwrap();
    assert_eq!(
        session_error(device.create().await),
        SessionError::LogExists
    );
    assert_eq!(account.links().len(), 1);
}

#[tokio::test]
async fn added_key_can_sign() {
    let account = Account::with_log().await;
    let device = account.device();
    let key = account.keys[SECOND_KEY].to_verifying_key();
    let draft = Draft::Message {
        message: Message::AddKey(
            AddKeyBody::signature_key::<TestSuite>(&key, KeyScope::Default).unwrap(),
        ),
        new_key: Some(key),
    };
    device
        .engine
        .append(ACTOR, draft, &account.keys[FIRST_KEY])
        .await
        .unwrap();

    let draft = Draft::Message {
        message: flag(1),
        new_key: None,
    };
    device
        .engine
        .append(ACTOR, draft, &account.keys[SECOND_KEY])
        .await
        .unwrap();
    assert_eq!(account.count(&flag(1)).await, 1);
}

/// The second key has not signed a link, so a new device first reads the log with the first key.
#[tokio::test]
async fn unused_key_needs_a_pull() {
    let account = Account::with_log().await;
    let key = account.keys[SECOND_KEY].to_verifying_key();
    let draft = Draft::Message {
        message: Message::AddKey(
            AddKeyBody::signature_key::<TestSuite>(&key, KeyScope::Default).unwrap(),
        ),
        new_key: Some(key),
    };
    let first = account.device();
    first
        .engine
        .append(ACTOR, draft, &account.keys[FIRST_KEY])
        .await
        .unwrap();

    let append = async |device: &Device, id: u8| {
        let draft = Draft::Message {
            message: flag(id),
            new_key: None,
        };
        device
            .engine
            .append(ACTOR, draft, &account.keys[SECOND_KEY])
            .await
    };
    let device = account.device();
    let reason = verify_reason(append(&device, 1).await);
    assert_eq!(reason, VerifyErrorReason::NotAnchored);
    assert_eq!(device.pending(), None);

    device.pull().await.unwrap();
    append(&device, 1).await.unwrap();
    append(&account.device(), 2).await.unwrap();
}

/// Stops an append at every operation, before and after it takes effect. The device then restarts
/// with what it stored.
#[tokio::test]
async fn crash_at_every_operation() {
    let mut published = 0;
    let mut forgotten = 0;

    for draft in [None, Some(flag(1))] {
        for effect in [Effect::Lost, Effect::Applied] {
            for operation in 0.. {
                let account = match draft {
                    None => Account::new(),
                    Some(_) => Account::with_log().await,
                };
                let device = account.device();
                device.faults.get().fail_at = Some((operation, effect));

                let result = match &draft {
                    None => device.create().await,
                    Some(message) => device.append(message.clone()).await,
                };
                if result.is_ok() {
                    assert!(device.faults.get().operations <= operation);
                    break;
                }

                let had_pending = device.pending().is_some();
                let sent_before = account.links();
                let device = account.restart(device.storage);
                let synced = device.pull().await.unwrap();
                assert_eq!(had_pending, matches!(synced.outbox, Outbox::Published(_)));
                assert_eq!(device.pending(), None);

                let length = usize::from(draft.is_some());
                let is_published = account.links().len() == length + 1;
                assert_eq!(is_published, had_pending || sent_before.len() > length);
                assert!(account.links().starts_with(&sent_before));
                if is_published {
                    published += 1;
                } else {
                    forgotten += 1;
                }

                // The device is not stuck.
                if !is_published && draft.is_none() {
                    device.create().await.unwrap();
                }
                device.append(flag(2)).await.unwrap();
            }
        }
    }

    assert!(published > 0 && forgotten > 0);
}

#[tokio::test]
async fn concurrent_appends() {
    const DEVICES: u8 = 4;
    const MESSAGES: u8 = 5;

    let account = Account::with_log().await;
    let run = |id: u8| {
        let device = account.device();
        async move {
            let mut conflicts = 0;
            for index in 0..MESSAGES {
                while let Err(error) = device.append(flag(id * MESSAGES + index)).await {
                    let error = session_error::<()>(Err(error));
                    assert_eq!(error, SessionError::Conflict);
                    conflicts += 1;
                }
            }
            conflicts
        }
    };
    let conflicts = tokio::join!(run(0), run(1), run(2), run(3));

    assert!(conflicts.0 + conflicts.1 + conflicts.2 + conflicts.3 > 0);
    assert_eq!(account.links().len(), 1 + usize::from(DEVICES * MESSAGES));
    for id in 0..DEVICES * MESSAGES {
        assert_eq!(account.count(&flag(id)).await, 1);
    }
}

/// Both devices succeed if they sign in the same millisecond, because the links are then equal.
#[tokio::test]
async fn concurrent_genesis() {
    for (step, expected) in [(0, 2), (1, 1)] {
        let mut account = Account::new();
        account.clock = Clock::new(step);
        let (first, second) = (account.device(), account.device());
        let (first, second) = tokio::join!(first.create(), second.create());

        let results = [first, second];
        let successes = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(successes, expected);
        for error in results.into_iter().filter(Result::is_err) {
            assert_eq!(session_error(error), SessionError::Conflict);
        }
        assert_eq!(account.links().len(), 1);
    }
}

/// The log of the first device is not anchored for the second one, which has another key.
#[tokio::test]
async fn genesis_with_different_keys() {
    let account = Account::with_log().await;
    let first = account.backend.get().server.links.pop().unwrap();
    let device = account.device();
    account.backend.get().behavior = Behavior::FalseConflict;
    let result = device
        .engine
        .append(ACTOR, Draft::Genesis, &account.keys[SECOND_KEY])
        .await;
    assert_eq!(session_error(result), SessionError::Unconfirmed);

    account.backend.get().behavior = Behavior::Honest;
    account.backend.get().server.links.push(first);
    let anchor = Anchor::SignedBy(vec![account.keys[SECOND_KEY].thumbprint()]);
    let reason = verify_reason(device.pull_from(anchor).await);
    assert_eq!(reason, VerifyErrorReason::NotAnchored);
    assert!(device.pending().is_some());

    let synced = device.pull().await.unwrap();
    assert!(matches!(synced.outbox, Outbox::Dropped(_)));
}

/// The anchor is for the log of the server. The pending link is the device's own.
#[tokio::test]
async fn pending_link_needs_no_anchor() {
    let account = Account::new();
    let device = account.device();
    // Load, fetch, save, save, submit.
    device.faults.get().fail_at = Some((4, Effect::Lost));
    let result = device.create().await;
    assert_eq!(session_error(result), SessionError::Unconfirmed);

    let anchor = Anchor::SignedBy(vec![account.keys[SECOND_KEY].thumbprint()]);
    let synced = device.pull_from(anchor).await.unwrap();
    assert!(matches!(synced.outbox, Outbox::Published(_)));
}

/// One engine shared by two tasks runs one append after the other.
#[tokio::test]
async fn one_engine_is_serialized() {
    let account = Account::with_log().await;
    let device = account.device();
    let (first, second) = tokio::join!(device.append(flag(1)), device.append(flag(2)));

    first.unwrap();
    second.unwrap();
    assert_eq!(account.links().len(), 3);
}

/// Devices append at the same time while requests and storage fail at random. Every message ends
/// up on the log once.
#[tokio::test]
async fn random_faults() {
    const SEEDS: u64 = 20;
    const MESSAGES: u8 = 4;
    const FAULT_PROBABILITY: f64 = 0.15;

    for seed in 0..SEEDS {
        let account = Account::with_log().await;
        let run = |id: u8| {
            let device = account.device();
            let rng = ChaCha8Rng::seed_from_u64(seed * 3 + u64::from(id));
            device.faults.get().random = Some((rng, FAULT_PROBABILITY));

            async move {
                for index in 0..MESSAGES {
                    append_until_logged(&device, flag(id * MESSAGES + index)).await;
                }
            }
        };
        tokio::join!(run(0), run(1), run(2));

        assert_eq!(account.links().len(), 1 + 3 * usize::from(MESSAGES));
        for id in 0..3 * MESSAGES {
            assert_eq!(account.count(&flag(id)).await, 1, "seed {seed}");
        }
    }
}

async fn append_until_logged(device: &Device, message: Message) {
    loop {
        if device.append(message.clone()).await.is_ok() {
            return;
        }

        let synced = loop {
            match device.pull().await {
                Ok(synced) if !matches!(synced.outbox, Outbox::Pending(_)) => break synced,
                Ok(_) | Err(SyncError::Remote(_) | SyncError::Storage(_)) => continue,
                Err(error) => panic!("Unexpected error {error}"),
            }
        };
        if occurrences(&synced.log.unwrap(), &message) > 0 {
            return;
        }
    }
}

/// Another device takes the position of a link that was never uploaded.
#[tokio::test]
async fn overtaken_link_is_dropped() {
    let account = Account::with_log().await;
    let (first, second) = (account.device(), account.device());
    // Load, fetch, save, save, submit.
    first.faults.get().fail_at = Some((4, Effect::Lost));
    let result = first.append(flag(1)).await;
    assert_eq!(session_error(result), SessionError::Unconfirmed);

    second.append(flag(2)).await.unwrap();
    let result = first.append(flag(3)).await;
    assert_eq!(session_error(result), SessionError::Unsettled);

    let synced = first.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Dropped(flag(1)));
    assert_eq!(first.pull().await.unwrap().outbox, Outbox::Empty);
    first.append(flag(3)).await.unwrap();
    assert_eq!(account.count(&flag(1)).await, 0);
}

#[tokio::test]
async fn repeated_request_succeeds() {
    let account = Account::with_log().await;
    let device = account.device();
    device.pull().await.unwrap();
    account.backend.get().behavior = Behavior::Repeated;

    let log = device.append(flag(1)).await.unwrap();
    assert_eq!(occurrences(&log, &flag(1)), 1);
    assert_eq!(device.pending(), None);
}

#[tokio::test]
async fn false_conflict_stays_pending() {
    let account = Account::with_log().await;
    let device = account.device();
    account.backend.get().behavior = Behavior::FalseConflict;
    let result = device.append(flag(1)).await;
    assert_eq!(session_error(result), SessionError::Unconfirmed);
    let sent = device.pending().unwrap();

    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Pending(flag(1)));

    account.backend.get().behavior = Behavior::Honest;
    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Published(flag(1)));
    assert_eq!(occurrences(&synced.log.unwrap(), &flag(1)), 1);
    assert_eq!(account.links()[1], sent.link, "The same link is sent again");
}

#[tokio::test]
async fn rejected_link_is_forgotten() {
    let account = Account::with_log().await;
    let device = account.device();
    account.backend.get().behavior = Behavior::Rejecting;
    let result = device.append(flag(1)).await;
    assert_eq!(session_error(result), SessionError::Rejected);
    assert_eq!(device.pending(), None);

    // A link left over from an earlier append.
    account.backend.get().behavior = Behavior::FalseConflict;
    let result = device.append(flag(2)).await;
    assert_eq!(session_error(result), SessionError::Unconfirmed);
    account.backend.get().behavior = Behavior::Rejecting;
    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Dropped(flag(2)));
    assert_eq!(device.pending(), None);
}

/// A failed upload does not keep the device from reading.
#[tokio::test]
async fn pull_survives_failed_upload() {
    let account = Account::with_log().await;
    let device = account.device();
    account.backend.get().behavior = Behavior::FalseConflict;
    device.append(flag(1)).await.unwrap_err();

    let device = account.restart(device.storage);
    // Load, fetch, save, submit.
    device.faults.get().fail_at = Some((3, Effect::Lost));
    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Pending(flag(1)));
    assert_eq!(synced.log.unwrap().head().sequence, 0);
}

#[tokio::test]
async fn hidden_links_are_detected() {
    let account = Account::with_log().await;
    let device = account.device();
    device.append(flag(1)).await.unwrap();
    let stored = device.storage.get().clone();

    account.backend.get().server.links.pop();
    let reason = verify_reason(device.pull().await);
    assert_eq!(reason, VerifyErrorReason::PinMismatch);

    account.backend.get().server.links.clear();
    let reason = verify_reason(device.pull().await);
    assert_eq!(reason, VerifyErrorReason::PinMismatch);
    assert_eq!(*device.storage.get(), stored, "The pin is kept");
}

/// The server accepts a link and then serves the log without it.
#[tokio::test]
async fn replaced_link_is_detected() {
    let account = Account::with_log().await;
    let (first, second) = (account.device(), account.device());
    first.append(flag(1)).await.unwrap();

    account.backend.get().server.links.pop();
    second.append(flag(2)).await.unwrap();
    let reason = verify_reason(first.pull().await);
    assert_eq!(reason, VerifyErrorReason::PinMismatch);
}

/// Unreadable storage is not treated as a first contact, which would accept any log.
#[tokio::test]
async fn storage_failure_stops_sync() {
    let account = Account::with_log().await;
    let device = account.device();
    device.faults.get().fail_at = Some((0, Effect::Lost));

    assert!(matches!(device.pull().await, Err(SyncError::Storage(_))));
    assert_eq!(device.faults.get().operations, 1);
}

/// A log that fails verification is not written to.
#[tokio::test]
async fn nothing_is_sent_to_bad_logs() {
    let account = Account::with_log().await;
    let device = account.device();
    let sent = account.backend.get().submissions.len();
    let other = TestKey::new(3).to_verifying_key();
    account.backend.get().server.keys = vec![other];

    let reason = verify_reason(device.append(flag(1)).await);
    assert_eq!(reason, VerifyErrorReason::UnknownKey);
    assert_eq!(account.backend.get().submissions.len(), sent);
    assert!(device.storage.get().is_none());
}

/// A pending link of a type this version does not know is kept for a version that does.
#[tokio::test]
async fn unregistered_pending_link() {
    let account = Account::with_log().await;
    let device = account.device();
    account.backend.get().behavior = Behavior::FalseConflict;
    device.append(flag(1)).await.unwrap_err();
    account.backend.get().behavior = Behavior::Honest;

    let mut device = account.restart(device.storage);
    let remote = SimRemote {
        backend: account.backend.clone(),
        faults: device.faults.clone(),
    };
    let storage = SimStorage {
        log: device.storage.clone(),
        faults: device.faults.clone(),
    };
    device.engine = SyncEngine::new(remote, storage, Registry::new());

    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Pending(flag(1)));
    assert_eq!(account.links().len(), 1);
}

/// The upload was stored but not confirmed. Appending the message again without a pull would log it
/// twice.
#[tokio::test]
async fn published_link_is_unsettled() {
    let account = Account::with_log().await;
    let device = account.device();
    // Load, fetch, save, save, submit.
    device.faults.get().fail_at = Some((4, Effect::Applied));
    let result = device.append(flag(1)).await;
    assert_eq!(session_error(result), SessionError::Unconfirmed);

    let result = device.append(flag(1)).await;
    assert_eq!(session_error(result), SessionError::Unsettled);
    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Published(flag(1)));
    assert_eq!(account.count(&flag(1)).await, 1);
}

/// A sparse reader does not see its message, and learns from the outbox whether it was logged.
#[tokio::test]
async fn sparse_outcome_is_known() {
    // Load, fetch, save, save, submit, save.
    for (operation, expected) in [
        (3, Outbox::Empty),
        (4, Outbox::Published(flag(1))),
        (5, Outbox::Published(flag(1))),
    ] {
        let account = Account::with_log().await;
        let device = account.device();
        device.faults.get().fail_at = Some((operation, Effect::Lost));
        device.append(flag(1)).await.unwrap_err();

        let reader = Reader {
            replay: Replay::Sparse {
                types: Default::default(),
            },
            entitlement: Visibility::Private,
        };
        let synced = device
            .engine
            .pull(ACTOR, reader, own_log(&account.keys))
            .await
            .unwrap();
        assert_eq!(synced.outbox, expected);
    }
}

/// The server withholds the public key of the pending link's signer.
#[tokio::test]
async fn withheld_key_keeps_the_link() {
    let account = Account::with_log().await;
    let device = account.device();
    let key = account.keys[SECOND_KEY].to_verifying_key();
    let draft = Draft::Message {
        message: Message::AddKey(
            AddKeyBody::signature_key::<TestSuite>(&key, KeyScope::Default).unwrap(),
        ),
        new_key: Some(key),
    };
    let engine = &device.engine;
    engine
        .append(ACTOR, draft, &account.keys[FIRST_KEY])
        .await
        .unwrap();

    account.backend.get().behavior = Behavior::FalseConflict;
    let draft = Draft::Message {
        message: flag(1),
        new_key: None,
    };
    let result = engine.append(ACTOR, draft, &account.keys[SECOND_KEY]).await;
    assert_eq!(session_error(result), SessionError::Unconfirmed);

    account.backend.get().behavior = Behavior::Honest;
    let withheld = account.backend.get().server.keys.pop().unwrap();
    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Pending(flag(1)));

    account.backend.get().server.keys.push(withheld);
    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Published(flag(1)));
}

/// The first upload was stored, and the server refuses the second instead of reporting a conflict.
#[tokio::test]
async fn refused_duplicate_is_published() {
    let account = Account::with_log().await;
    let device = account.device();
    account.backend.get().behavior = Behavior::StoreButReject;
    device.append(flag(1)).await.unwrap();
    assert_eq!(account.count(&flag(1)).await, 1);
}

#[test]
fn futures_are_send() {
    fn assert_send(_: impl Send) {}

    let device = Account::new().device();
    assert_send(device.pull());
    assert_send(device.append(flag(1)));
    assert_send(device.engine.stored(ACTOR));
}
