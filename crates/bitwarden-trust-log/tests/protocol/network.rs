//! The server, the auditors and the clock.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
};

use bitwarden_central_log::{
    AuditError, AuditStorageError, Auditor, AuditorState, AuditorStorage, CentralLog, EpochHash,
    LogId, Progress, Proposal, Quorum,
};
use bitwarden_crypto::{
    CoseKeyBytes, CryptoError, KeyStore, SignatureAlgorithm, SignedObject, SigningNamespace,
    VerifyingKey,
};
use bitwarden_trust_log::{
    ActorId, EncodedLink, LinkHash, Replay, Visibility,
    sync::{
        CentralPolicy, FetchRequest, Fetched, ServedLog, Submission, SubmitOutcome, entry_key,
        entry_value,
    },
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_bytes::ByteArray;

use crate::{
    common::{SimIds, SimSigningKey},
    server::{Request, serve},
    wire::{Outer, outer_hash},
};

pub const LOG_ID: LogId = LogId::from_bytes([1; 16]);
pub const AUDITORS: usize = 4;
pub const DISHONEST: usize = 1;
pub const EPOCH_INTERVAL: TimeDelta = TimeDelta::hours(1);
pub const MAX_AGE: TimeDelta = TimeDelta::hours(3);
pub const MAX_DELAY: TimeDelta = TimeDelta::hours(3);
/// The view every client is shown unless the server lies.
pub const HONEST_VIEW: usize = 0;

const START: i64 = 1_800_000_000_000;

#[derive(Clone)]
pub struct Clock(Arc<AtomicI64>);

impl Clock {
    fn new() -> Self {
        Self(Arc::new(AtomicI64::new(START)))
    }

    pub fn now(&self) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(self.0.load(Ordering::Relaxed)).unwrap()
    }

    pub fn advance(&self, time: TimeDelta) {
        self.0.fetch_add(time.num_milliseconds(), Ordering::Relaxed);
    }
}

/// The stored log and public keys of one actor.
#[derive(Clone, Default)]
pub struct StoredActor {
    pub links: Vec<EncodedLink>,
    pub keys: Vec<CoseKeyBytes>,
}

type Tamper = Arc<dyn Fn(&FetchRequest, Fetched) -> Fetched + Send + Sync>;

/// One version of everything the server stores.
#[derive(Clone)]
pub struct View {
    pub actors: HashMap<ActorId, StoredActor>,
    pub central: CentralLog,
    /// Whether new links are added to the central log.
    pub is_recording: bool,
    /// Changes what is served.
    pub tamper: Option<Tamper>,
}

impl View {
    pub fn fetch(&self, request: &FetchRequest) -> Fetched {
        let honest = Fetched {
            log: self.log(request),
            proof: request.prove_from.and_then(|from| {
                let links = self.links(request.actor).len() as u64;
                let keys: Vec<_> = (from..=links)
                    .map(|sequence| entry_key(request.actor, sequence))
                    .collect();
                self.central.prove(&keys)
            }),
        };

        match &self.tamper {
            Some(tamper) => tamper(request, honest),
            None => honest,
        }
    }

    fn log(&self, request: &FetchRequest) -> ServedLog {
        let Some(actor) = self.actors.get(&request.actor) else {
            return ServedLog::default();
        };

        let served = match &request.replay {
            Replay::Full => Request::Full,
            Replay::Sparse { types } => Request::Sparse(types.clone()),
        };
        ServedLog {
            links: serve(&actor.links, &served, Visibility::Private),
            keys: actor.keys.clone(),
        }
    }

    pub fn links(&self, actor: ActorId) -> &[EncodedLink] {
        self.actors
            .get(&actor)
            .map_or(&[], |actor| actor.links.as_slice())
    }

    fn submit(&mut self, actor: ActorId, submission: &Submission) -> SubmitOutcome {
        let outer = Outer::parse(&submission.link.outer);
        let links = self.links(actor);
        let previous = links.last().map_or([0; 32], |link| outer_hash(&link.outer));
        if outer.sequence != links.len() as u64 || outer.previous != previous {
            return SubmitOutcome::Conflict;
        }

        let stored = self.actors.entry(actor).or_default();
        stored.links.push(submission.link.clone());
        stored.keys.extend(submission.new_key.clone());
        if self.is_recording {
            self.record(actor, &submission.link);
        }
        SubmitOutcome::Accepted
    }

    /// Adds a link to the central log.
    pub fn record(&mut self, actor: ActorId, link: &EncodedLink) {
        let sequence = Outer::parse(&link.outer).sequence;
        let hash = LinkHash::from_bytes(outer_hash(&link.outer));
        self.central
            .insert(entry_key(actor, sequence), entry_value(hash))
            .unwrap();
    }

    /// Removes the links of an actor from `length` on, but not from the central log.
    pub fn truncate(&mut self, actor: ActorId, length: usize) {
        self.actors.get_mut(&actor).unwrap().links.truncate(length);
        if length == 0 {
            self.actors.remove(&actor);
        }
    }
}

/// The server, as seen by clients and tests.
#[derive(Clone)]
pub struct Server(Arc<RwLock<Vec<View>>>);

impl Server {
    pub fn views(&self) -> RwLockWriteGuard<'_, Vec<View>> {
        self.0.write().unwrap()
    }

    pub fn read(&self) -> RwLockReadGuard<'_, Vec<View>> {
        self.0.read().unwrap()
    }

    /// Copies the honest view, and returns the number of the copy.
    pub fn fork(&self) -> usize {
        let mut views = self.views();
        let fork = views[HONEST_VIEW].clone();
        views.push(fork);
        views.len() - 1
    }

    pub fn submit(&self, view: usize, actor: ActorId, submission: &Submission) -> SubmitOutcome {
        self.views()[view].submit(actor, submission)
    }
}

/// How an auditor behaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conduct {
    Honest,
    /// Does not answer.
    Offline,
    /// Signs everything.
    Colluding,
}

#[derive(Clone, Default)]
pub struct AuditorDisk {
    state: Arc<Mutex<Option<AuditorState>>>,
    /// Makes the next save fail after it took effect.
    pub crashes: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl AuditorStorage for AuditorDisk {
    async fn load(&self) -> Result<Option<AuditorState>, AuditStorageError> {
        Ok(*self.state.lock().unwrap())
    }

    async fn replace(
        &self,
        previous: Option<&AuditorState>,
        state: &AuditorState,
    ) -> Result<(), AuditStorageError> {
        let mut stored = self.state.lock().unwrap();
        if stored.as_ref() != previous {
            return Err(AuditStorageError::new("changed"));
        }

        *stored = Some(*state);

        if self.crashes.swap(false, Ordering::Relaxed) {
            return Err(AuditStorageError::new("crashed"));
        }
        Ok(())
    }
}

pub struct SimAuditor {
    auditor: Auditor<AuditorDisk>,
    pub disk: AuditorDisk,
    pub conduct: Conduct,
    key: SimSigningKey,
}

pub struct Network {
    /// The central log clients expect.
    pub log_id: LogId,
    pub clock: Clock,
    pub server: Server,
    pub auditors: Vec<SimAuditor>,
    pub quorum: Quorum,
    store: KeyStore<SimIds>,
}

impl Network {
    pub fn new() -> Self {
        let store = KeyStore::default();
        let keys = (0..AUDITORS).map(|id| add_key(&store, slot(id))).collect();
        let quorum = Quorum::new(keys, DISHONEST).unwrap();
        let view = View {
            actors: HashMap::new(),
            central: CentralLog::new(LOG_ID, quorum.clone()),
            is_recording: true,
            tamper: None,
        };
        let auditors = (0..AUDITORS)
            .map(|id| {
                let disk = AuditorDisk::default();
                SimAuditor {
                    auditor: Auditor::new(LOG_ID, disk.clone()),
                    disk,
                    conduct: Conduct::Honest,
                    key: slot(id),
                }
            })
            .collect();

        Self {
            log_id: LOG_ID,
            clock: Clock::new(),
            server: Server(Arc::new(RwLock::new(vec![view]))),
            auditors,
            quorum,
            store,
        }
    }

    pub fn policy(&self) -> CentralPolicy {
        CentralPolicy {
            log_id: self.log_id,
            quorum: self.quorum.clone(),
            max_age: MAX_AGE,
            max_delay: MAX_DELAY,
        }
    }

    /// Waits for the next epoch of the honest view, and publishes it.
    pub async fn next_epoch(&self) {
        self.clock.advance(EPOCH_INTERVAL);
        assert_eq!(self.publish(HONEST_VIEW).await, Progress::Published);
    }

    /// Asks every auditor to sign the next epoch of a view.
    pub async fn publish(&self, view: usize) -> Progress {
        self.server.views()[view].central.propose(self.clock.now());

        let mut progress = Progress::Waiting(self.quorum.threshold());
        for id in 0..AUDITORS {
            if let Ok(signature) = self.ask(id, view).await {
                // Fails if the auditor signed the same proposal in an earlier attempt.
                let result = self.server.views()[view].central.add_signature(signature);
                progress = result.unwrap_or(progress);
            }
        }
        progress
    }

    /// Asks one auditor to sign the last epoch of a view.
    pub async fn ask(&self, id: usize, view: usize) -> Result<SignedObject, AuditError> {
        let auditor = &self.auditors[id];
        let checked = auditor.auditor.state().await?;
        let next = checked.map_or(0, |state| state.number);
        let proposals: Vec<Proposal> = {
            let views = self.server.views();
            let central = &views[view].central;
            let missed = central.proposals_from(next);
            // An auditor that is ahead of the view is shown its last epoch.
            match missed {
                [] => central
                    .proposals_from(0)
                    .last()
                    .into_iter()
                    .cloned()
                    .collect(),
                missed => missed.to_vec(),
            }
        };

        match auditor.conduct {
            Conduct::Honest => {
                let now = self.clock.now();
                auditor
                    .auditor
                    .audit(&proposals, now, auditor.key, &self.store)
                    .await
            }
            Conduct::Offline => Err(AuditError::Storage(AuditStorageError::new("offline"))),
            Conduct::Colluding => Ok(self.sign(id, proposals.last().unwrap().epoch.hash())?),
        }
    }

    /// Signs an epoch with the key of an auditor, without any check.
    pub fn sign(&self, id: usize, epoch: EpochHash) -> Result<SignedObject, CryptoError> {
        let hash = ByteArray::new(*epoch.as_bytes());
        let ctx = self.store.context();
        ctx.sign(slot(id), &hash, &SigningNamespace::CentralLogEpoch)
    }

    /// Restarts an auditor with what it stored.
    pub fn restart_auditor(&mut self, id: usize) {
        let auditor = &mut self.auditors[id];
        auditor.auditor = Auditor::new(LOG_ID, auditor.disk.clone());
    }
}

fn slot(id: usize) -> SimSigningKey {
    SimSigningKey::Account(u8::try_from(id).unwrap())
}

/// Creates a signature key.
pub fn add_key(store: &KeyStore<SimIds>, slot: SimSigningKey) -> VerifyingKey {
    let mut ctx = store.context_mut();
    let key = ctx.make_signing_key(SignatureAlgorithm::MlDsa44);
    ctx.persist_signing_key(key, slot).unwrap();
    ctx.get_verifying_key(slot).unwrap()
}
