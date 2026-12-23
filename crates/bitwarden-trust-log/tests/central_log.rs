//! Runs a central log with auditors.

#![allow(clippy::unwrap_used)]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use bitwarden_crypto::{
    KeyStore, SignatureAlgorithm, SignedObject, SigningKey, SigningNamespace, VerifyingKey,
    key_slot_ids,
};
use bitwarden_trust_log::central::{
    AuditError, AuditStorageError, Auditor, AuditorState, AuditorStorage, CentralLog, EntryKey,
    EntryValue, Epoch, EpochHash, InsertError, LogId, Lookup, Progress, Proposal, PrunedTree,
    Quorum, QuorumError, RootHash, SignedEpoch, SubmitError,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_bytes::ByteArray;

/// The previous and the new state of a write.
type LateWrite = Arc<Mutex<Option<(Option<AuditorState>, AuditorState)>>>;
type IsExpected<'a> = &'a dyn Fn(&AuditError) -> bool;

const LOG_ID: LogId = LogId::from_bytes([1; 16]);
const OTHER_LOG_ID: LogId = LogId::from_bytes([2; 16]);
const AUDITORS: u8 = 4;
const DISHONEST: usize = 1;

const EPOCH_BYTES: &str = "860150010101010101010101010101010101010558200303030303030303030303030303030303030303030303030303030303030303582004040404040404040404040404040404040404040404040404040404040404041903e8";
const EPOCH_HASH: &str = "1f42bf9988ee85d16bc4342f89ffb00250b4cef888dce12e40fd554bd3cfa068";

key_slot_ids! {
    #[symmetric]
    pub enum SymmetricKey {
        #[local]
        Local(LocalId),
    }

    #[private]
    pub enum PrivateKey {
        #[local]
        Local(LocalId),
    }

    #[signing]
    pub enum AuditorKey {
        Auditor(u8),
        #[local]
        Local(LocalId),
    }

    pub AuditorIds => SymmetricKey, PrivateKey, AuditorKey;
}

/// Storage that survives a restart of the auditor.
#[derive(Clone, Default)]
struct MemoryStorage {
    state: Arc<Mutex<Option<AuditorState>>>,
    is_failing: Arc<AtomicBool>,
    /// Where to put writes that never complete.
    late: Arc<Mutex<Option<LateWrite>>>,
}

impl MemoryStorage {
    fn write(
        &self,
        previous: Option<AuditorState>,
        state: AuditorState,
    ) -> Result<(), AuditStorageError> {
        let mut stored = self.state.lock().unwrap();
        if *stored != previous {
            return Err(AuditStorageError::new("changed"));
        }

        *stored = Some(state);
        Ok(())
    }
}

#[async_trait::async_trait]
impl AuditorStorage for MemoryStorage {
    async fn load(&self) -> Result<Option<AuditorState>, AuditStorageError> {
        Ok(*self.state.lock().unwrap())
    }

    async fn replace(
        &self,
        previous: Option<&AuditorState>,
        state: &AuditorState,
    ) -> Result<(), AuditStorageError> {
        if self.is_failing.load(Ordering::Relaxed) {
            return Err(AuditStorageError::new("disk full"));
        }

        let late = self.late.lock().unwrap().clone();
        if let Some(late) = late {
            *late.lock().unwrap() = Some((previous.copied(), *state));
            std::future::pending::<()>().await;
        }
        self.write(previous.copied(), *state)
    }
}

/// A central log with its auditors.
struct World {
    log: CentralLog,
    quorum: Quorum,
    auditors: Vec<Auditor<MemoryStorage>>,
    storages: Vec<MemoryStorage>,
    store: KeyStore<AuditorIds>,
}

impl World {
    fn new() -> Self {
        let store = KeyStore::<AuditorIds>::default();
        let keys = (0..AUDITORS).map(|id| add_auditor(&store, id)).collect();
        let quorum = Quorum::new(keys, DISHONEST).unwrap();
        let mut world = Self {
            log: CentralLog::new(LOG_ID, quorum.clone()),
            quorum,
            auditors: Vec::new(),
            storages: Vec::new(),
            store,
        };

        for _ in 0..AUDITORS {
            let storage = MemoryStorage::default();
            world.auditors.push(Auditor::new(LOG_ID, storage.clone()));
            world.storages.push(storage);
        }
        world
    }

    async fn audit(&self, id: u8, proposals: &[Proposal]) -> Result<SignedObject, AuditError> {
        self.audit_at(id, proposals, time(1_000_000)).await
    }

    async fn audit_at(
        &self,
        id: u8,
        proposals: &[Proposal],
        now: DateTime<Utc>,
    ) -> Result<SignedObject, AuditError> {
        self.auditors[usize::from(id)]
            .audit(proposals, now, AuditorKey::Auditor(id), &self.store)
            .await
    }

    /// Publishes an epoch with the queued entries.
    async fn publish(&mut self, second: i64) {
        let proposal = self.log.propose(time(second)).clone();
        for id in 0..AUDITORS {
            let signature = self
                .audit(id, std::slice::from_ref(&proposal))
                .await
                .unwrap();
            self.log.add_signature(signature).unwrap();
        }
    }

    fn sign(&self, id: u8, epoch: &Epoch, namespace: SigningNamespace) -> SignedObject {
        let hash = ByteArray::new(*epoch.hash().as_bytes());
        self.store
            .context()
            .sign(AuditorKey::Auditor(id), &hash, &namespace)
            .unwrap()
    }
}

fn add_auditor(store: &KeyStore<AuditorIds>, id: u8) -> VerifyingKey {
    let key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let verifying_key = key.to_verifying_key();

    let mut context = store.context_mut();
    let slot = context.add_local_signing_key(key);
    context
        .persist_signing_key(slot, AuditorKey::Auditor(id))
        .unwrap();
    verifying_key
}

fn time(second: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(second, 0).unwrap()
}

fn key(id: u8) -> EntryKey {
    // Spread over the tree, with 0x55 as an arbitrary filler.
    let mut bytes = [0x55; 32];
    bytes[0] = id.reverse_bits();
    EntryKey::from_bytes(bytes)
}

fn value(id: u8) -> EntryValue {
    EntryValue::from_bytes([id; 32])
}

fn verifying_keys(count: usize) -> Vec<VerifyingKey> {
    (0..count)
        .map(|_| SigningKey::make(SignatureAlgorithm::MlDsa44).to_verifying_key())
        .collect()
}

#[tokio::test]
async fn publishes_and_proves() {
    let mut world = World::new();
    world.log.insert(key(1), value(1)).unwrap();
    assert!(world.log.prove(&[key(1)]).is_none());
    world.publish(10).await;

    // Queued, but not published.
    world.log.insert(key(2), value(2)).unwrap();
    let proof = world.log.prove(&[key(1), key(2)]).unwrap();

    assert!(world.quorum.is_met(&proof.epoch));
    assert_eq!(proof.tree.root(), proof.epoch.epoch.root);
    assert_eq!(proof.tree.get(&key(1)), Lookup::Present(value(1)));
    assert_eq!(proof.tree.get(&key(2)), Lookup::Absent);

    world.publish(20).await;
    let proof = world.log.prove(&[key(2)]).unwrap();
    assert_eq!(proof.epoch.epoch.number, 1);
    assert_eq!(proof.tree.get(&key(2)), Lookup::Present(value(2)));
}

#[tokio::test]
async fn publishes_without_new_entries() {
    let mut world = World::new();
    world.publish(10).await;
    let first = world.log.published().unwrap().epoch;
    world.publish(20).await;
    let second = world.log.published().unwrap().epoch;

    assert_eq!(second.root, first.root);
    assert_eq!(second.previous, first.hash());
    assert!(second.timestamp > first.timestamp);
}

/// The clock of the server is set back after some auditors signed.
#[tokio::test]
async fn keeps_proposal_of_the_future() {
    let mut world = World::new();
    let proposal = world.log.propose(time(2_000)).clone();
    let signature = world.audit(0, std::slice::from_ref(&proposal)).await;
    world.log.add_signature(signature.unwrap()).unwrap();

    assert_eq!(world.log.propose(time(1_000)).epoch, proposal.epoch);
}

/// The clock of the server was wrong when it created a proposal. No auditor signed it.
#[tokio::test]
async fn withdraws_a_proposal() {
    let mut world = World::new();
    world.log.withdraw();
    world.log.insert(key(1), value(1)).unwrap();
    world.log.propose(time(100_000_000));
    world.log.insert(key(2), value(2)).unwrap();
    world.log.withdraw();

    let proposal = world.log.propose(time(10)).clone();
    assert_eq!(proposal.entries.len(), 2);
    assert_eq!(world.log.proposals_from(0).len(), 1);
    world.publish(10).await;
    assert_eq!(world.log.published().unwrap().epoch, proposal.epoch);
}

/// The clock of the server is set back.
#[tokio::test]
async fn time_always_advances() {
    let mut world = World::new();
    world.publish(20).await;
    world.publish(10).await;

    let epoch = world.log.published().unwrap().epoch;
    assert_eq!((epoch.number, epoch.timestamp), (1, 20_001));
}

#[tokio::test]
async fn keeps_unpublished_proposal() {
    let mut world = World::new();
    world.log.insert(key(1), value(1)).unwrap();
    let proposal = world.log.propose(time(10)).clone();

    for id in 0..2 {
        let signature = world
            .audit(id, std::slice::from_ref(&proposal))
            .await
            .unwrap();
        let missing = usize::from(2 - id);
        assert_eq!(
            world.log.add_signature(signature),
            Ok(Progress::Waiting(missing))
        );
        assert!(world.log.published().is_none());

        world.log.insert(key(2 + id), value(2)).unwrap();
        assert_eq!(world.log.propose(time(20)).epoch, proposal.epoch);
    }

    let signature = world
        .audit(2, std::slice::from_ref(&proposal))
        .await
        .unwrap();
    assert_eq!(world.log.add_signature(signature), Ok(Progress::Published));
    // The last signature arrives after the epoch was published.
    let signature = world.audit(3, &[proposal]).await.unwrap();
    assert_eq!(world.log.add_signature(signature), Ok(Progress::Published));

    assert_eq!(world.log.published().unwrap().signatures.len(), 4);
    assert_eq!(world.log.propose(time(20)).entries.len(), 2);
}

#[tokio::test]
async fn entries_cannot_be_added_twice() {
    let mut world = World::new();

    world.log.insert(key(1), value(1)).unwrap();
    assert_eq!(world.log.insert(key(1), value(2)), Err(InsertError::Exists));
    world.log.propose(time(10));
    assert_eq!(world.log.insert(key(1), value(2)), Err(InsertError::Exists));
    world.publish(10).await;
    assert_eq!(world.log.insert(key(1), value(1)), Err(InsertError::Exists));
}

#[tokio::test]
async fn rejects_other_signatures() {
    let mut world = World::new();
    let epoch = world.log.propose(time(10)).epoch;
    let other_epoch = Epoch { number: 1, ..epoch };
    let signature = world.sign(0, &epoch, SigningNamespace::CentralLogEpoch);
    world.log.add_signature(signature.clone()).unwrap();

    let stranger = World::new().sign(1, &epoch, SigningNamespace::CentralLogEpoch);
    let invalid = [
        signature,
        stranger,
        world.sign(1, &other_epoch, SigningNamespace::CentralLogEpoch),
        world.sign(1, &epoch, SigningNamespace::TrustLog),
    ];
    for signature in invalid {
        assert_eq!(
            world.log.add_signature(signature),
            Err(SubmitError::InvalidSignature)
        );
    }
}

/// The fourth signature arrives after the next epoch was proposed.
#[tokio::test]
async fn accepts_late_signatures() {
    let mut world = World::new();
    let first = world.log.propose(time(10)).epoch;
    let sign = |id, epoch| world.sign(id, epoch, SigningNamespace::CentralLogEpoch);
    let signatures = [0, 1, 2, 3].map(|id| sign(id, &first));
    let [late, others @ ..] = signatures;
    for signature in others {
        world.log.add_signature(signature).unwrap();
    }

    let second = world.log.propose(time(20)).epoch;
    assert_eq!(world.log.add_signature(late), Ok(Progress::Published));
    assert_eq!(world.log.published().unwrap().signatures.len(), 4);
    assert_eq!(world.log.propose(time(20)).epoch, second);
}

/// The server has more auditors than the client trusts.
#[tokio::test]
async fn ignores_foreign_signatures() {
    let mut world = World::new();
    let epoch = world.log.propose(time(10)).epoch;
    let stranger = World::new();
    let signatures = [&stranger, &world]
        .into_iter()
        .flat_map(|world| {
            (0..AUDITORS).map(|id| world.sign(id, &epoch, SigningNamespace::CentralLogEpoch))
        })
        .collect();

    assert!(world.quorum.is_met(&SignedEpoch { epoch, signatures }));
}

#[tokio::test]
async fn counts_each_auditor_once() {
    let mut world = World::new();
    let epoch = world.log.propose(time(10)).epoch;
    let sign = |id| world.sign(id, &epoch, SigningNamespace::CentralLogEpoch);
    let is_met = |signatures| world.quorum.is_met(&SignedEpoch { epoch, signatures });

    assert!(!is_met(vec![]));
    assert!(!is_met(vec![sign(0), sign(1)]));
    assert!(!is_met(vec![sign(0), sign(1), sign(1), sign(0)]));
    assert!(is_met(vec![sign(0), sign(1), sign(3)]));
}

#[test]
fn quorums_share_honest_auditor() {
    for auditors in 1..8 {
        for dishonest in 0..auditors {
            let quorum = Quorum::new(verifying_keys(auditors), dishonest).unwrap();

            let shared = (2 * quorum.threshold()).saturating_sub(auditors);
            assert!(shared > dishonest, "{auditors} auditors, {dishonest}");
            assert!(quorum.threshold() <= auditors);
        }
    }
}

#[test]
fn rejects_unsafe_quorums() {
    let new = |keys, dishonest| Quorum::new(keys, dishonest).unwrap_err();

    assert!(matches!(new(vec![], 0), QuorumError::TooFewAuditors));
    assert!(matches!(
        new(verifying_keys(2), 2),
        QuorumError::TooFewAuditors
    ));

    let key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let twice = vec![key.to_verifying_key(), key.to_verifying_key()];
    assert!(matches!(new(twice, 0), QuorumError::DuplicateAuditor));

    assert!(matches!(
        new(verifying_keys(65), 0),
        QuorumError::TooManyAuditors
    ));

    let old = SigningKey::make(SignatureAlgorithm::Ed25519).to_verifying_key();
    assert!(matches!(new(vec![old], 0), QuorumError::UnsupportedKey));
}

#[tokio::test]
async fn an_auditor_catches_up() {
    let mut world = World::new();
    for id in 0..5 {
        world.log.insert(key(id), value(id)).unwrap();
        let proposal = world.log.propose(time(i64::from(id))).clone();
        for auditor in 0..3 {
            let signature = world.audit(auditor, std::slice::from_ref(&proposal)).await;
            world.log.add_signature(signature.unwrap()).unwrap();
        }
    }

    let newest = world.log.proposals_from(4);
    assert!(matches!(
        world.audit(3, newest).await,
        Err(AuditError::NotNext(4))
    ));
    let signature = world.audit(3, world.log.proposals_from(0)).await.unwrap();
    assert_eq!(world.log.add_signature(signature), Ok(Progress::Published));
    assert!(world.log.proposals_from(5).is_empty());
    assert!(world.log.proposals_from(u64::MAX).is_empty());
}

#[tokio::test]
async fn signs_one_epoch_per_number() {
    let mut world = World::new();
    let mut fork = world.log.clone();
    let proposal = world.log.propose(time(10)).clone();
    fork.insert(key(1), value(1)).unwrap();
    let forked = fork.propose(time(10)).clone();

    world
        .audit(0, std::slice::from_ref(&proposal))
        .await
        .unwrap();
    assert!(matches!(
        world.audit(0, std::slice::from_ref(&forked)).await,
        Err(AuditError::Fork(0))
    ));

    // The answer was lost.
    let signature = world
        .audit(0, std::slice::from_ref(&proposal))
        .await
        .unwrap();
    world.log.add_signature(signature).unwrap();

    // The auditor restarts.
    let storage = world.storages[0].clone();
    world.auditors[0] = Auditor::new(LOG_ID, storage);
    assert!(matches!(
        world.audit(0, &[forked]).await,
        Err(AuditError::Fork(0))
    ));
}

#[tokio::test]
async fn unsaved_epoch_is_not_signed() {
    let mut world = World::new();
    let proposal = world.log.propose(time(10)).clone();

    world.storages[0].is_failing.store(true, Ordering::Relaxed);
    let result = world.audit(0, std::slice::from_ref(&proposal)).await;
    assert!(matches!(result, Err(AuditError::Storage(_))));

    world.storages[0].is_failing.store(false, Ordering::Relaxed);
    world.audit(0, &[proposal]).await.unwrap();
}

/// An audit is cancelled while its state is written. The write takes effect after the auditor
/// signed another version.
#[tokio::test]
async fn late_write_is_refused() {
    let mut world = World::new();
    let mut fork = world.log.clone();
    let first = [world.log.propose(time(10)).clone()];
    fork.insert(key(1), value(1)).unwrap();
    let second = [fork.propose(time(10)).clone()];

    let late = Arc::new(Mutex::new(None));
    *world.storages[0].late.lock().unwrap() = Some(late.clone());
    {
        let mut cancelled = Box::pin(world.audit(0, &first));
        tokio::select! {
            biased;
            _ = &mut cancelled => panic!("The write is not complete"),
            _ = tokio::task::yield_now() => {}
        }
    }
    *world.storages[0].late.lock().unwrap() = None;
    world.audit(0, &second).await.unwrap();

    let (previous, state) = late.lock().unwrap().take().unwrap();
    assert!(world.storages[0].write(previous, state).is_err());
    assert!(matches!(
        world.audit(0, &first).await,
        Err(AuditError::Fork(0))
    ));
}

#[tokio::test]
async fn older_epoch_is_not_signed() {
    let mut world = World::new();
    world.publish(10).await;
    world.publish(20).await;

    let old = &world.log.proposals_from(0)[..1];
    assert!(matches!(
        world.audit(0, old).await,
        Err(AuditError::Outdated)
    ));
    assert!(matches!(
        world.audit(0, &[]).await,
        Err(AuditError::Outdated)
    ));
}

#[tokio::test]
async fn rejects_manipulated_proposals() {
    let mut world = World::new();
    for id in 0..10 {
        world.log.insert(key(id), value(id)).unwrap();
    }
    world.publish(10).await;
    world.log.insert(key(10), value(10)).unwrap();
    world.log.insert(key(11), value(11)).unwrap();
    let valid = world.log.propose(time(20)).clone();
    let state = world.auditors[0].state().await.unwrap();

    let with_epoch = |change: fn(&mut Epoch)| {
        let mut proposal = valid.clone();
        change(&mut proposal.epoch);
        proposal
    };
    let other_log = with_epoch(|epoch| epoch.log_id = OTHER_LOG_ID);
    let skips = with_epoch(|epoch| epoch.number = 2);
    let other_previous = with_epoch(|epoch| epoch.previous = EpochHash::from_bytes([1; 32]));
    let same_time = with_epoch(|epoch| epoch.timestamp = 10_000);
    let future = with_epoch(|epoch| epoch.timestamp = 2_000_000_000);
    let other_root = with_epoch(|epoch| epoch.root = RootHash::from_bytes([1; 32]));

    let mut hides_entry = valid.clone();
    hides_entry.entries.pop();
    let mut lists_entry = valid.clone();
    lists_entry.entries.push((key(12), value(12)));
    let mut changes_entry = valid.clone();
    changes_entry.entries[0].1 = value(12);
    let mut repeats_entry = valid.clone();
    repeats_entry.entries.push(valid.entries[0]);
    let mut other_tree = valid.clone();
    other_tree.proof = PrunedTree::from_bytes(&[]).unwrap();

    let is_tree_error = |error: &AuditError| matches!(error, AuditError::InvalidTree(1));
    let is_time_error = |error: &AuditError| matches!(error, AuditError::InvalidTime(1));
    let is_not_next = |error: &AuditError| matches!(error, AuditError::NotNext(_));
    let is_wrong_log = |error: &AuditError| matches!(error, AuditError::WrongLog);
    let cases: [(Proposal, IsExpected); 11] = [
        (other_log, &is_wrong_log),
        (skips, &is_not_next),
        (other_previous, &is_not_next),
        (same_time, &is_time_error),
        (future, &is_time_error),
        (other_root, &is_tree_error),
        (hides_entry, &is_tree_error),
        (lists_entry, &is_tree_error),
        (changes_entry, &is_tree_error),
        (repeats_entry, &is_tree_error),
        (other_tree, &is_tree_error),
    ];
    for (position, (proposal, is_expected)) in cases.into_iter().enumerate() {
        let error = world.audit(0, &[proposal]).await.unwrap_err();
        assert!(is_expected(&error), "case {position}: {error:?}");
    }

    // A refusal changes nothing.
    assert_eq!(world.auditors[0].state().await.unwrap(), state);
    world.audit(0, &[valid]).await.unwrap();
}

/// A server that rewrites its tree has a consistent tree, but not one that extends the audited one.
#[tokio::test]
async fn rejects_rewritten_tree() {
    let mut world = World::new();
    world.log.insert(key(1), value(1)).unwrap();
    world.log.insert(key(2), value(2)).unwrap();
    world.publish(10).await;
    let first = world.log.published().unwrap().epoch;

    let rewritten = [
        vec![(key(1), value(1))],
        vec![(key(1), value(3)), (key(2), value(2))],
    ];
    for entries in rewritten {
        let mut fake = World::new();
        for (key, value) in entries {
            fake.log.insert(key, value).unwrap();
        }
        fake.publish(10).await;
        fake.log.insert(key(4), value(4)).unwrap();
        let mut proposal = fake.log.propose(time(20)).clone();
        proposal.epoch.previous = first.hash();

        assert!(matches!(
            world.audit(0, &[proposal]).await,
            Err(AuditError::InvalidTree(1))
        ));
    }
}

#[tokio::test]
async fn allows_some_clock_skew() {
    let mut world = World::new();
    let proposal = world.log.propose(time(1_000)).clone();
    let proposals = std::slice::from_ref(&proposal);
    let skew = TimeDelta::minutes(5);

    let early = time(1_000) - skew - TimeDelta::seconds(1);
    let result = world.audit_at(0, proposals, early).await;
    assert!(matches!(result, Err(AuditError::InvalidTime(0))));
    world
        .audit_at(0, proposals, time(1_000) - skew)
        .await
        .unwrap();
}

#[test]
fn epochs_round_trip() {
    let epoch = Epoch {
        log_id: LOG_ID,
        number: 5,
        previous: EpochHash::from_bytes([3; 32]),
        root: RootHash::from_bytes([4; 32]),
        timestamp: 1_000,
    };
    let bytes = epoch.to_bytes();

    assert_eq!(Epoch::from_bytes(&bytes), Some(epoch));
    assert_eq!(Epoch::from_bytes(&[&bytes[..], &[0]].concat()), None);
    for position in 0..bytes.len() * 8 {
        let mut changed = bytes.clone();
        changed[position / 8] ^= 1 << (position % 8);
        assert_ne!(Epoch::from_bytes(&changed), Some(epoch));
    }

    let mut other_version = bytes.clone();
    // The version follows the array header.
    other_version[1] = 2;
    assert_eq!(Epoch::from_bytes(&other_version), None);
}

/// Encoded by hand, hashed with Python's hashlib.
#[test]
fn epoch_vector() {
    let epoch = Epoch {
        log_id: LOG_ID,
        number: 5,
        previous: EpochHash::from_bytes([3; 32]),
        root: RootHash::from_bytes([4; 32]),
        timestamp: 1_000,
    };

    assert_eq!(hex::encode(epoch.to_bytes()), EPOCH_BYTES);
    assert_eq!(hex::encode(epoch.hash().as_bytes()), EPOCH_HASH);
}
