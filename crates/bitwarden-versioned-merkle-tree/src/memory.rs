use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{PoisonError, RwLock},
};

use crate::{Epoch, Position, Storage, WriteError};

type Records = BTreeMap<Position, Vec<u8>>;

/// Keeps all epochs in memory.
#[derive(Debug, Default)]
pub struct MemoryStorage {
    epochs: RwLock<BTreeMap<Epoch, Records>>,
}

impl MemoryStorage {
    /// Creates a storage without epochs.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Storage for MemoryStorage {
    type Error = Infallible;

    async fn latest_epoch(&self) -> Result<Option<Epoch>, Infallible> {
        let epochs = self.epochs.read().unwrap_or_else(PoisonError::into_inner);

        Ok(epochs.keys().next_back().copied())
    }

    async fn read(&self, epoch: Epoch, position: &Position) -> Result<Option<Vec<u8>>, Infallible> {
        let epochs = self.epochs.read().unwrap_or_else(PoisonError::into_inner);

        Ok(epochs
            .get(&epoch)
            .and_then(|records| records.get(position))
            .cloned())
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<Infallible>> {
        let mut epochs = self.epochs.write().unwrap_or_else(PoisonError::into_inner);
        if epochs.contains_key(&epoch) {
            return Err(WriteError::EpochExists);
        }

        epochs.insert(epoch, records.into_iter().collect());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::check_storage;

    #[tokio::test]
    async fn follows_the_storage_contract() {
        check_storage(&MemoryStorage::new()).await;
    }
}
