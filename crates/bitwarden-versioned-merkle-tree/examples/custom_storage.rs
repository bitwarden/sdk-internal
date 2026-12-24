//! This example demonstrates how to implement [`Storage`] for an ordered key-value store, and how
//! to check the implementation.
//!
//! ```text
//! cargo run -p bitwarden-versioned-merkle-tree --example custom_storage --features conformance
//! ```

#![allow(clippy::print_stdout)]

use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    sync::{Mutex, MutexGuard},
};

use bitwarden_versioned_merkle_tree::{
    Epoch, EpochHeader, Position, Storage, ValueHash, VersionedMerkleTree, WriteError,
    conformance::check_storage,
};

type Records = BTreeMap<Vec<u8>, Vec<u8>>;

const EPOCH_LEN: usize = size_of::<u64>();

/// Stands in for a database. Keys are sorted as bytes, and the lock is a transaction.
#[derive(Default)]
struct KeyValueStorage {
    records: Mutex<Records>,
}

/// Error of the database.
#[derive(Debug)]
struct UnavailableError;

impl fmt::Display for UnavailableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("The database is unavailable")
    }
}

impl Error for UnavailableError {}

/// Returns `epoch ‖ position`. Big-endian numbers sort epochs by age.
fn record_key(epoch: Epoch, position: &Position) -> Vec<u8> {
    [&epoch.number().to_be_bytes(), position.as_bytes()].concat()
}

/// Every epoch has records, so the last key belongs to the newest epoch.
fn newest(records: &Records) -> Option<Epoch> {
    let (key, _) = records.last_key_value()?;
    let number: &[u8; EPOCH_LEN] = key.first_chunk()?;

    Some(Epoch::new(u64::from_be_bytes(*number)))
}

impl KeyValueStorage {
    fn transaction(&self) -> Result<MutexGuard<'_, Records>, UnavailableError> {
        self.records.lock().map_err(|_| UnavailableError)
    }
}

impl Storage for KeyValueStorage {
    type Error = UnavailableError;

    async fn latest_epoch(&self) -> Result<Option<Epoch>, UnavailableError> {
        Ok(newest(&*self.transaction()?))
    }

    async fn read(
        &self,
        epoch: Epoch,
        position: &Position,
    ) -> Result<Option<Vec<u8>>, UnavailableError> {
        Ok(self
            .transaction()?
            .get(&record_key(epoch, position))
            .cloned())
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<UnavailableError>> {
        // The check and all writes are in one transaction. Otherwise, two servers could write the
        // same epoch.
        let mut stored = self.transaction().map_err(WriteError::Storage)?;
        if newest(&stored) >= Some(epoch) {
            return Err(WriteError::EpochExists);
        }

        for (position, record) in records {
            stored.insert(record_key(epoch, &position), record);
        }

        Ok(())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    // Panics if the storage breaks the contract. Run this in the tests of a backend.
    check_storage(&KeyValueStorage::default()).await;
    println!("the storage follows the contract");

    let tree = VersionedMerkleTree::new(KeyValueStorage::default());
    let value = ValueHash::from([1; 32]);
    let pending = tree
        .prepare(EpochHeader::NO_PREVIOUS, &[(b"alice", value)])
        .await?;
    let epoch = tree.commit(pending).await?;

    assert_eq!(tree.lookup(b"alice", epoch).await?, Some(value));
    println!("alice is stored in epoch {epoch}");

    Ok(())
}
