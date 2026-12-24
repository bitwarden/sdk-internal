//! Tests with storage that is damaged, slow, or breaks the contract.

#![allow(clippy::unwrap_used)]

use std::{collections::BTreeMap, convert::Infallible, sync::Mutex};

use bitwarden_versioned_merkle_tree::{
    Epoch, LookupError, MemoryStorage, Position, PrepareError, Storage, ValueHash,
    VersionedMerkleTree, WriteError,
};

const KEY: &[u8] = b"key";
/// First byte of the key hash of the only leaf, after the version and two bitmaps.
const LEAF_KEY_AT: usize = 1 + 32 + 32;

fn value(byte: u8) -> ValueHash {
    [byte; 32].into()
}

/// Flips a bit in the key hash of the first leaf of each record that is read.
struct BitRot(MemoryStorage);

impl Storage for BitRot {
    type Error = Infallible;

    async fn latest_epoch(&self) -> Result<Option<Epoch>, Infallible> {
        self.0.latest_epoch().await
    }

    async fn read(&self, epoch: Epoch, position: &Position) -> Result<Option<Vec<u8>>, Infallible> {
        let mut record = self.0.read(epoch, position).await?;
        if let Some(record) = &mut record {
            record[LEAF_KEY_AT] ^= 1;
        }

        Ok(record)
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<Infallible>> {
        self.0.write_epoch(epoch, records).await
    }
}

async fn misplaced_leaf() -> VersionedMerkleTree<BitRot> {
    let tree = VersionedMerkleTree::new(BitRot(MemoryStorage::new()));
    let pending = tree.prepare(&[(KEY, value(1))]).await.unwrap();
    tree.commit(pending).await.unwrap();
    tree
}

#[tokio::test]
async fn prepare_reports_misplaced_leaf() {
    let tree = misplaced_leaf().await;

    let result = tree.prepare(&[(KEY, value(2))]).await;
    assert!(
        matches!(result, Err(PrepareError::Corrupt { .. })),
        "{result:?}"
    );
}

#[tokio::test]
async fn lookup_reports_misplaced_leaf() {
    let tree = misplaced_leaf().await;

    let result = tree.lookup(KEY, Epoch::FIRST).await;
    assert!(
        matches!(result, Err(LookupError::Corrupt { .. })),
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
    let pending = tree.prepare(&[(KEY, value(1))]).await.unwrap();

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
