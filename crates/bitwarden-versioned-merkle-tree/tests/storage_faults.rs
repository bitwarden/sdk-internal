//! Tests with storage that is damaged, slow, or breaks the contract.

#![allow(clippy::unwrap_used)]

use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use bitwarden_crypto_primitives::sha3_256;
use bitwarden_versioned_merkle_tree::{
    CommitError, Epoch, EpochHeader, LookupError, MemoryStorage, Position, PrepareError, RootHash,
    Storage, ValueHash, VersionedMerkleTree, WriteError,
};

const KEY: &[u8] = b"key";
/// First byte of the key hash of the only leaf, after the version and two bitmaps.
const LEAF_KEY_AT: usize = 1 + 32 + 32;
const LEAF_VALUE_AT: usize = LEAF_KEY_AT + 32;
const CHECKSUM_LEN: usize = 8;

fn value(byte: u8) -> ValueHash {
    [byte; 32].into()
}

/// Root hash of the newest epoch, for tests that trust the storage.
async fn latest_root<S: Storage>(tree: &VersionedMerkleTree<S>) -> RootHash {
    match tree.latest_epoch().await.unwrap() {
        Some(latest) => tree.root_hash(latest).await.unwrap(),
        None => EpochHeader::NO_PREVIOUS,
    }
}

/// Changes the byte at an offset of each record that is read, and corrects the checksum.
struct Forged {
    storage: MemoryStorage,
    at: usize,
}

fn forge(record: &mut Vec<u8>, at: usize) {
    record[at] ^= 1;
    record.truncate(record.len() - CHECKSUM_LEN);

    let body = [b"bitwarden-vmt-v1-record\0", &record[..]].concat();
    record.extend_from_slice(&sha3_256::digest(&body)[..CHECKSUM_LEN]);
}

impl Storage for Forged {
    type Error = Infallible;

    async fn latest_epoch(&self) -> Result<Option<Epoch>, Infallible> {
        self.storage.latest_epoch().await
    }

    async fn read(&self, epoch: Epoch, position: &Position) -> Result<Option<Vec<u8>>, Infallible> {
        let mut record = self.storage.read(epoch, position).await?;
        if let Some(record) = &mut record {
            forge(record, self.at);
        }

        Ok(record)
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<Infallible>> {
        self.storage.write_epoch(epoch, records).await
    }
}

/// Returns a tree with one key, and the root hash before the change.
async fn forged(at: usize) -> (VersionedMerkleTree<Forged>, RootHash) {
    let storage = MemoryStorage::new();
    let tree = VersionedMerkleTree::new(Forged { storage, at });
    let pending = tree
        .prepare(EpochHeader::NO_PREVIOUS, &[(KEY, value(1))])
        .await
        .unwrap();
    let root_hash = pending.root_hash();
    tree.commit(pending).await.unwrap();
    (tree, root_hash)
}

#[tokio::test]
async fn prepare_reports_misplaced_leaf() {
    let (tree, root_hash) = forged(LEAF_KEY_AT).await;

    let result = tree.prepare(root_hash, &[(KEY, value(2))]).await;
    assert!(
        matches!(result, Err(PrepareError::Corrupt { .. })),
        "{result:?}"
    );
}

#[tokio::test]
async fn lookup_reports_misplaced_leaf() {
    let (tree, _) = forged(LEAF_KEY_AT).await;

    let result = tree.lookup(KEY, Epoch::FIRST).await;
    assert!(
        matches!(result, Err(LookupError::Corrupt { .. })),
        "{result:?}"
    );
}

/// The changed tile is valid on its own. Only the remembered root hash shows the change.
#[tokio::test]
async fn prepare_reports_changed_root() {
    for at in [LEAF_KEY_AT + 5, LEAF_VALUE_AT] {
        let (tree, root_hash) = forged(at).await;

        let result = tree.prepare(root_hash, &[(b"other", value(2))]).await;
        assert!(
            matches!(
                result,
                Err(PrepareError::UnexpectedRoot {
                    latest: Some(Epoch::FIRST)
                })
            ),
            "{result:?}"
        );
    }
}

/// An empty storage is only accepted for the first epoch.
#[tokio::test]
async fn prepare_reports_lost_storage() {
    let tree = VersionedMerkleTree::new(MemoryStorage::new());

    let result = tree.prepare([1; 32].into(), &[(KEY, value(1))]).await;
    assert!(
        matches!(result, Err(PrepareError::UnexpectedRoot { latest: None })),
        "{result:?}"
    );
}

/// Lets other tasks run before it answers `latest_epoch`, like a request to a database.
struct SlowLatest(MemoryStorage);

impl Storage for SlowLatest {
    type Error = Infallible;

    async fn latest_epoch(&self) -> Result<Option<Epoch>, Infallible> {
        tokio::task::yield_now().await;
        self.0.latest_epoch().await
    }

    async fn read(&self, epoch: Epoch, position: &Position) -> Result<Option<Vec<u8>>, Infallible> {
        self.0.read(epoch, position).await
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<Infallible>> {
        self.0.write_epoch(epoch, records).await
    }
}

#[tokio::test]
async fn lookup_during_commit() {
    let tree = VersionedMerkleTree::new(SlowLatest(MemoryStorage::new()));
    let pending = tree
        .prepare(latest_root(&tree).await, &[(KEY, value(1))])
        .await
        .unwrap();

    // The lookup reads the root before the commit, and the newest epoch after it.
    let (found, committed) =
        tokio::join!(biased; tree.lookup(KEY, Epoch::FIRST), tree.commit(pending));

    assert_eq!(committed.unwrap(), Epoch::FIRST);
    assert_eq!(found.unwrap(), Some(value(1)));
}

/// Breaks the contract: only notices that an epoch exists if it is the newest.
#[cfg_attr(not(feature = "conformance"), allow(dead_code))]
#[derive(Default)]
struct OverwritesHistory {
    epochs: Mutex<BTreeMap<Epoch, BTreeMap<Position, Vec<u8>>>>,
}

impl Storage for OverwritesHistory {
    type Error = Infallible;

    async fn latest_epoch(&self) -> Result<Option<Epoch>, Infallible> {
        Ok(self.epochs.lock().unwrap().keys().next_back().copied())
    }

    async fn read(&self, epoch: Epoch, position: &Position) -> Result<Option<Vec<u8>>, Infallible> {
        let epochs = self.epochs.lock().unwrap();
        Ok(epochs.get(&epoch).and_then(|at| at.get(position)).cloned())
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<Infallible>> {
        let mut epochs = self.epochs.lock().unwrap();
        if epochs.keys().next_back() == Some(&epoch) {
            return Err(WriteError::EpochExists);
        }

        epochs.insert(epoch, records.into_iter().collect());
        Ok(())
    }
}

#[cfg(feature = "conformance")]
#[tokio::test]
#[should_panic(expected = "must return EpochExists")]
async fn conformance_rejects_overwriting() {
    bitwarden_versioned_merkle_tree::conformance::check_storage(&OverwritesHistory::default())
        .await;
}

/// Flips one bit of each record that is read.
#[derive(Default)]
struct FlippedBit {
    storage: MemoryStorage,
    bit: AtomicUsize,
    root_len: AtomicUsize,
}

impl Storage for &FlippedBit {
    type Error = Infallible;

    async fn latest_epoch(&self) -> Result<Option<Epoch>, Infallible> {
        self.storage.latest_epoch().await
    }

    async fn read(&self, epoch: Epoch, position: &Position) -> Result<Option<Vec<u8>>, Infallible> {
        let mut record = self.storage.read(epoch, position).await?;
        let bit = self.bit.load(Ordering::Relaxed);
        if let Some(byte) = record.as_mut().and_then(|record| record.get_mut(bit / 8)) {
            *byte ^= 1 << (bit % 8);
        }

        Ok(record)
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<Infallible>> {
        let root = records
            .iter()
            .find(|(position, _)| position.as_bytes().is_empty());
        let len = root.map_or(0, |(_, record)| record.len());
        self.root_len.store(len, Ordering::Relaxed);

        self.storage.write_epoch(epoch, records).await
    }
}

/// Includes the epochs of inner slots, which no other hash covers.
#[tokio::test]
async fn every_flipped_bit_is_reported() {
    let storage = FlippedBit::default();
    let tree = VersionedMerkleTree::new(&storage);
    let keys: Vec<_> = (0..40_u8).map(|number| [number]).collect();
    let updates: Vec<_> = keys.iter().map(|key| (&key[..], value(1))).collect();
    let pending = tree
        .prepare(latest_root(&tree).await, &updates)
        .await
        .unwrap();
    tree.commit(pending).await.unwrap();

    for bit in 0..storage.root_len.load(Ordering::Relaxed) * 8 {
        storage.bit.store(bit, Ordering::Relaxed);
        let result = tree.root_hash(Epoch::FIRST).await;
        assert!(
            matches!(result, Err(LookupError::Corrupt { .. })),
            "bit {bit}: {result:?}"
        );
    }
}

#[tokio::test]
async fn commit_rejects_epoch_of_other_tree() {
    let ours = VersionedMerkleTree::new(MemoryStorage::new());
    let theirs = VersionedMerkleTree::new(MemoryStorage::new());
    for (tree, byte) in [(&ours, 1), (&theirs, 2)] {
        let pending = tree
            .prepare(latest_root(tree).await, &[(KEY, value(byte))])
            .await
            .unwrap();
        tree.commit(pending).await.unwrap();
    }

    let pending = theirs
        .prepare(latest_root(&theirs).await, &[(b"other", value(3))])
        .await
        .unwrap();
    let result = ours.commit(pending).await;

    assert!(
        matches!(result, Err(CommitError::UnexpectedRoot { epoch }) if epoch == Epoch::new(1)),
        "{result:?}"
    );
    assert_eq!(ours.latest_epoch().await.unwrap(), Some(Epoch::FIRST));
}
