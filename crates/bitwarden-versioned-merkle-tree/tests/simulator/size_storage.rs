use std::{
    collections::HashMap,
    convert::Infallible,
    sync::{Arc, Mutex},
};

use bitwarden_versioned_merkle_tree::{Epoch, Position, Storage, WriteError};

use crate::dir_storage::Traffic;

#[derive(Default)]
struct State {
    latest: Option<Epoch>,
    newest: HashMap<Position, (Epoch, Vec<u8>)>,
    /// Part of the header of the newest epoch.
    previous_root: Option<(Epoch, Vec<u8>)>,
    traffic: Traffic,
}

/// Counts the size of all epochs, but keeps only the newest record of each position, and the root
/// before it, in memory.
///
/// Commits only read these. Older epochs cannot be queried.
#[derive(Clone, Default)]
pub struct SizeStorage {
    state: Arc<Mutex<State>>,
}

impl SizeStorage {
    pub fn traffic(&self) -> Traffic {
        self.state.lock().unwrap().traffic
    }
}

impl Storage for SizeStorage {
    type Error = Infallible;

    async fn latest_epoch(&self) -> Result<Option<Epoch>, Infallible> {
        Ok(self.state.lock().unwrap().latest)
    }

    async fn read(&self, epoch: Epoch, position: &Position) -> Result<Option<Vec<u8>>, Infallible> {
        let mut state = self.state.lock().unwrap();
        let previous_root = state
            .previous_root
            .iter()
            .filter(|_| position.as_bytes().is_empty());
        let mut kept = state.newest.get(position).into_iter().chain(previous_root);
        let Some(record) = kept
            .find(|(at, _)| *at == epoch)
            .map(|(_, record)| record.clone())
        else {
            return Ok(None);
        };

        state.traffic.add_read(&record);
        Ok(Some(record))
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<Infallible>> {
        let mut state = self.state.lock().unwrap();
        if state.latest >= Some(epoch) {
            return Err(WriteError::EpochExists);
        }

        state.latest = Some(epoch);
        state.traffic.add_writes(&records);
        for (position, record) in records {
            let is_root = position.as_bytes().is_empty();
            let replaced = state.newest.insert(position, (epoch, record));
            if is_root {
                state.previous_root = replaced;
            }
        }

        Ok(())
    }
}
