use std::future::Future;

use thiserror::Error;

use crate::{Epoch, Position};

/// Stores the records of the tree, each at `/[epoch]/[position]`. A record has at most 16449 bytes.
///
/// Implementations can use `async fn`, if the future is `Send`.
pub trait Storage {
    /// Error of the backend.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Returns the newest epoch, or `None` if there is none.
    fn latest_epoch(&self) -> impl Future<Output = Result<Option<Epoch>, Self::Error>> + Send;

    /// Returns the record that was written for exactly this epoch and position.
    fn read(
        &self,
        epoch: Epoch,
        position: &Position,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> + Send;

    /// Writes all records of an epoch, or none.
    ///
    /// Must return [`WriteError::EpochExists`] if the epoch exists, also if another writer adds it
    /// at the same time.
    fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> impl Future<Output = Result<(), WriteError<Self::Error>>> + Send;
}

/// Why [`Storage::write_epoch`] failed.
#[derive(Debug, Error)]
pub enum WriteError<E> {
    /// The epoch was already written.
    #[error("The epoch exists")]
    EpochExists,

    /// The backend failed.
    #[error("The storage failed")]
    Storage(#[source] E),
}
