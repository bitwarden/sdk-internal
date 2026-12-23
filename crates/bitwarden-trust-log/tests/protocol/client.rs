//! A device that reads and extends logs with the real sync engine.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use bitwarden_trust_log::protocol::{
    log::{
        ActorId, AddKeyBody, Anchor, KeyScope, Message, Replay, RevocationReason, RevokeKeyBody,
        Visibility,
    },
    sync::{
        Assurance, CentralLogError, FetchRequest, Reader, RemoteError, SessionError, StorageError,
        StorageRepository, SubmitOutcome, SyncError, SyncRemote,
    },
};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

use crate::{
    common::{
        Appended, Draft, Fetched, StoredLog, Submission, SyncEngine, Synced,
        suite::{TestKey, TestSuite},
    },
    messages::registry,
    network::{HONEST_VIEW, Network, Server},
};

/// The positions of the keys in [`AccountKeys`].
pub const FIRST_KEY: usize = 0;
pub const SECOND_KEY: usize = 1;

/// Separates the numbers of the keys of users and organizations.
const KEYS_PER_KIND: u32 = 1_000_000;

pub type AccountKeys = [TestKey; 2];

/// Fails operations at random. A failed operation may still take effect.
#[derive(Clone, Default)]
pub struct Faults(Arc<Mutex<Option<(ChaCha8Rng, f64)>>>);

impl Faults {
    pub fn set(&self, seed: u64, probability: f64) {
        *self.0.lock().unwrap() = Some((ChaCha8Rng::seed_from_u64(seed), probability));
    }

    pub fn clear(&self) {
        *self.0.lock().unwrap() = None;
    }

    fn attempt<T>(&self, operation: impl FnOnce() -> T) -> Result<T, &'static str> {
        let mut faults = self.0.lock().unwrap();
        let Some((rng, probability)) = faults.as_mut() else {
            return Ok(operation());
        };

        if !rng.random_bool(*probability) {
            return Ok(operation());
        }
        if rng.random_bool(0.5) {
            operation();
        }
        Err("failed")
    }
}

struct SimRemote {
    server: Server,
    view: Arc<AtomicUsize>,
    faults: Faults,
}

#[async_trait::async_trait]
impl SyncRemote<TestSuite> for SimRemote {
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, RemoteError> {
        // Lets other devices run.
        tokio::task::yield_now().await;

        let view = self.view.load(Ordering::Relaxed);
        self.faults
            .attempt(|| self.server.read()[view].fetch(request))
            .map_err(RemoteError::new)
    }

    async fn submit(
        &self,
        actor: ActorId,
        submission: &Submission,
    ) -> Result<SubmitOutcome, RemoteError> {
        tokio::task::yield_now().await;

        let view = self.view.load(Ordering::Relaxed);
        self.faults
            .attempt(|| self.server.submit(view, actor, submission))
            .map_err(RemoteError::new)
    }
}

/// The storage of a device.
#[derive(Clone, Default)]
pub struct Disk(Arc<Mutex<HashMap<ActorId, StoredLog>>>);

impl Disk {
    pub fn get(&self, actor: ActorId) -> Option<StoredLog> {
        self.0.lock().unwrap().get(&actor).cloned()
    }
}

struct SimStorage {
    disk: Disk,
    faults: Faults,
}

#[async_trait::async_trait]
impl StorageRepository<TestSuite> for SimStorage {
    async fn load(&self, actor: ActorId) -> Result<Option<StoredLog>, StorageError> {
        self.faults
            .attempt(|| self.disk.get(actor))
            .map_err(StorageError::new)
    }

    async fn save(&self, actor: ActorId, log: &StoredLog) -> Result<(), StorageError> {
        self.faults
            .attempt(|| self.disk.0.lock().unwrap().insert(actor, log.clone()))
            .map(|_| ())
            .map_err(StorageError::new)
    }
}

pub struct Client {
    engine: SyncEngine<SimRemote, SimStorage>,
    pub disk: Disk,
    pub faults: Faults,
    /// The view the server shows to this client.
    view: Arc<AtomicUsize>,
    keys: AccountKeys,
}

impl Client {
    pub fn new(network: &Network, keys: &AccountKeys) -> Self {
        Self::with_disk(network, keys, Disk::default())
    }

    /// Starts a device with the storage of an earlier one.
    pub fn with_disk(network: &Network, keys: &AccountKeys, disk: Disk) -> Self {
        let faults = Faults::default();
        let view = Arc::new(AtomicUsize::new(HONEST_VIEW));
        let remote = SimRemote {
            server: network.server.clone(),
            view: view.clone(),
            faults: faults.clone(),
        };
        let storage = SimStorage {
            disk: disk.clone(),
            faults: faults.clone(),
        };

        let clock = network.clock.clone();
        let engine = SyncEngine::new(remote, storage, registry())
            .with_central_log(network.policy())
            .with_clock(move || clock.now());
        Self {
            engine,
            disk,
            faults,
            view,
            keys: *keys,
        }
    }

    pub fn show(&self, view: usize) {
        self.view.store(view, Ordering::Relaxed);
    }

    pub async fn create(&self, actor: ActorId) -> Result<Appended, SyncError> {
        self.engine
            .append(actor, Draft::Genesis, &self.keys[FIRST_KEY])
            .await
    }

    pub async fn append(&self, actor: ActorId, message: Message) -> Result<Appended, SyncError> {
        self.append_as(actor, message, FIRST_KEY).await
    }

    pub async fn append_as(
        &self,
        actor: ActorId,
        message: Message,
        key: usize,
    ) -> Result<Appended, SyncError> {
        let draft = Draft::Message {
            message,
            new_key: None,
        };
        self.engine.append(actor, draft, &self.keys[key]).await
    }

    /// Adds the second key.
    pub async fn add_key(&self, actor: ActorId) -> Result<Appended, SyncError> {
        let key = self.keys[SECOND_KEY].to_verifying_key();
        let draft = Draft::Message {
            message: Message::AddKey(
                AddKeyBody::signature_key::<TestSuite>(&key, KeyScope::Default).unwrap(),
            ),
            new_key: Some(key),
        };
        self.engine
            .append(actor, draft, &self.keys[FIRST_KEY])
            .await
    }

    /// Revokes the first key with the second one.
    pub async fn revoke_key(&self, actor: ActorId) -> Result<Appended, SyncError> {
        let message = Message::RevokeKey(RevokeKeyBody {
            key_id: self.keys[FIRST_KEY].id(),
            reason: RevocationReason::Rotation,
        });
        self.append_as(actor, message, SECOND_KEY).await
    }

    /// Reads a log without its application messages.
    pub async fn pull(&self, actor: ActorId) -> Result<Synced, SyncError> {
        let reader = Reader {
            replay: Replay::Sparse {
                types: BTreeSet::new(),
            },
            entitlement: Visibility::Private,
        };
        self.engine.pull(actor, reader, Anchor::FirstContact).await
    }

    /// Reads a log that must have a link signed by the first key.
    pub async fn pull_own(&self, actor: ActorId) -> Result<Synced, SyncError> {
        let reader = Reader {
            replay: Replay::Full,
            entitlement: Visibility::Private,
        };
        let anchor = Anchor::SignedBy(vec![self.keys[FIRST_KEY].thumbprint()]);
        self.engine.pull(actor, reader, anchor).await
    }

    /// Reads a complete log.
    pub async fn read(&self, actor: ActorId) -> Result<Synced, SyncError> {
        let reader = Reader {
            replay: Replay::Full,
            entitlement: Visibility::Private,
        };
        self.engine.pull(actor, reader, Anchor::FirstContact).await
    }

    /// Reads a log, and returns what the central log says about it.
    pub async fn check(&self, actor: ActorId) -> Result<Assurance, SessionError> {
        match self.pull(actor).await {
            Ok(synced) => Ok(synced.assurance),
            Err(SyncError::Session(error)) => Err(error),
            Err(error) => panic!("Unexpected error {error}"),
        }
    }
}

/// Returns the two keys of an account.
pub fn account_keys(actor: ActorId) -> AccountKeys {
    let id = u32::try_from(actor.id.as_u128()).unwrap();
    let first = u32::from(u8::from(actor.kind)) * KEYS_PER_KIND + 2 * id;

    [first, first + 1].map(TestKey::new)
}

pub fn refused(error: CentralLogError) -> Result<Assurance, SessionError> {
    Err(SessionError::CentralLog(error))
}
