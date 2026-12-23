//! Logs an epoch, its audit, and a rollback that is refused.
//!
//! Run with `cargo run -p bitwarden-trust-log --example central_log`.

#![allow(clippy::unwrap_used)]

#[path = "../tests/common/slots.rs"]
mod slots;

use std::sync::{Arc, Mutex};

use bitwarden_crypto::{KeyStore, SignatureAlgorithm};
use bitwarden_trust_log::{
    ActorId, ActorKind, Anchor, Bitwarden, Pin, Registry, Replay, StoreKey, Visibility,
    central::{
        AuditStorageError, Auditor, AuditorState, AuditorStorage, CentralLog, LogId, Quorum,
    },
    sync::{
        CentralPolicy, Draft, FetchRequest, Fetched, Reader, RemoteError, ServedLog, StorageError,
        StorageRepository, StoredLog, Submission, SubmitOutcome, SyncEngine, SyncRemote, entry_key,
        entry_value,
    },
};
use chrono::{TimeDelta, Utc};
use slots::{SimIds, SimSigningKey};
use tracing_subscriber::filter::LevelFilter;
use uuid::Uuid;

const LOG_ID: LogId = LogId::from_bytes([1; 16]);
const USER_KEY: SimSigningKey = SimSigningKey::Account(0);
const AUDITOR_KEY: SimSigningKey = SimSigningKey::Account(1);
const ACTOR: ActorId = ActorId {
    kind: ActorKind::User,
    id: Uuid::from_u128(1),
};

#[derive(Clone, Default)]
struct Memory<T>(Arc<Mutex<T>>);

#[async_trait::async_trait]
impl AuditorStorage for Memory<Option<AuditorState>> {
    async fn load(&self) -> Result<Option<AuditorState>, AuditStorageError> {
        Ok(*self.0.lock().unwrap())
    }

    async fn replace(
        &self,
        previous: Option<&AuditorState>,
        state: &AuditorState,
    ) -> Result<(), AuditStorageError> {
        let mut stored = self.0.lock().unwrap();
        if stored.as_ref() != previous {
            return Err(AuditStorageError::new("changed"));
        }

        *stored = Some(*state);
        Ok(())
    }
}

#[async_trait::async_trait]
impl StorageRepository<Bitwarden> for Memory<Option<StoredLog>> {
    async fn load(&self, _: ActorId) -> Result<Option<StoredLog>, StorageError> {
        Ok(self.0.lock().unwrap().clone())
    }

    async fn save(&self, _: ActorId, log: &StoredLog) -> Result<(), StorageError> {
        *self.0.lock().unwrap() = Some(log.clone());
        Ok(())
    }
}

/// The server, with the log of one user.
#[derive(Clone)]
struct Server {
    log: ServedLog,
    central: CentralLog,
}

#[async_trait::async_trait]
impl SyncRemote<Bitwarden> for Memory<Option<Server>> {
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, RemoteError> {
        let server = self.0.lock().unwrap();
        let server = server.as_ref().unwrap();
        let keys: Vec<_> = (0..=server.log.links.len() as u64)
            .map(|sequence| entry_key(request.actor, sequence))
            .collect();

        Ok(Fetched {
            log: server.log.clone(),
            proof: server.central.prove(&keys),
        })
    }

    async fn submit(
        &self,
        _: ActorId,
        submission: &Submission,
    ) -> Result<SubmitOutcome, RemoteError> {
        let mut server = self.0.lock().unwrap();
        let log = &mut server.as_mut().unwrap().log;
        log.links.push(submission.link.clone());
        log.keys.extend(submission.new_key.clone());
        Ok(SubmitOutcome::Accepted)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    tracing_subscriber::fmt()
        .with_max_level(LevelFilter::DEBUG)
        .without_time()
        .with_target(false)
        .init();

    let store = KeyStore::<SimIds>::default();
    for slot in [USER_KEY, AUDITOR_KEY] {
        let mut ctx = store.context_mut();
        let key = ctx.make_signing_key(SignatureAlgorithm::MlDsa44);
        ctx.persist_signing_key(key, slot).unwrap();
    }
    let auditor_key = store.context().get_verifying_key(AUDITOR_KEY).unwrap();
    let quorum = Quorum::new(vec![auditor_key], 0).unwrap();
    let server = Memory(Arc::new(Mutex::new(Some(Server {
        log: ServedLog::default(),
        central: CentralLog::new(LOG_ID, quorum.clone()),
    }))));
    let policy = CentralPolicy {
        log_id: LOG_ID,
        quorum,
        max_age: TimeDelta::hours(3),
        max_delay: TimeDelta::hours(3),
    };
    let device = || {
        SyncEngine::new(
            server.clone(),
            Memory::<Option<StoredLog>>::default(),
            Registry::new(),
        )
        .with_central_log(policy.clone())
    };

    // Not proven: there is no epoch yet.
    let appended = device()
        .append(ACTOR, Draft::Genesis, &StoreKey::new(&store, USER_KEY))
        .await
        .unwrap();

    publish(&server, appended.log.head(), &store).await;
    let reader = || Reader {
        replay: Replay::Full,
        entitlement: Visibility::Public,
    };
    let synced = device()
        .pull(ACTOR, reader(), Anchor::FirstContact)
        .await
        .unwrap();
    tracing::info!(assurance = ?synced.assurance, "Read the log");

    // The server hides the log from a new device.
    server.0.lock().unwrap().as_mut().unwrap().log = ServedLog::default();
    device()
        .pull(ACTOR, reader(), Anchor::FirstContact)
        .await
        .unwrap_err();
}

/// Publishes an epoch with the link at `head`.
async fn publish(server: &Memory<Option<Server>>, head: Pin, store: &KeyStore<SimIds>) {
    let proposal = {
        let mut server = server.0.lock().unwrap();
        let central = &mut server.as_mut().unwrap().central;
        let key = entry_key(head.actor, head.sequence);
        central.insert(key, entry_value(head.hash)).unwrap();
        central.propose(Utc::now()).clone()
    };

    let signature = Auditor::new(LOG_ID, Memory::<Option<AuditorState>>::default())
        .audit(&[proposal], Utc::now(), &StoreKey::new(store, AUDITOR_KEY))
        .await
        .unwrap();
    let mut server = server.0.lock().unwrap();
    let central = &mut server.as_mut().unwrap().central;
    central.add_signature(signature).unwrap();
}
