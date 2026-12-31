use thiserror::Error;

use crate::{Epoch, Position};

/// Why an epoch could not be read.
#[derive(Debug, Error)]
pub enum LookupError<E> {
    /// The epoch was not committed yet.
    #[error("Epoch {requested} does not exist")]
    EpochNotFound {
        /// The epoch that was asked for.
        requested: Epoch,
        /// The newest epoch, or `None` if there is none.
        latest: Option<Epoch>,
    },

    /// A record is missing, malformed, or does not match the hash in its parent.
    #[error("The record /{epoch}/{position} is corrupt")]
    Corrupt {
        /// Epoch of the record.
        epoch: Epoch,
        /// Position of the record.
        position: Position,
    },

    /// The backend failed.
    #[error("The storage failed")]
    Storage(#[source] E),
}

/// Why an epoch could not be prepared.
#[derive(Debug, Error)]
pub enum PrepareError<E> {
    /// A key is listed more than once.
    #[error("Update {index} has the same key as an earlier one")]
    DuplicateKey {
        /// Index of the repeated update.
        index: usize,
    },

    /// The newest epoch has another number or root hash than the expected one.
    ///
    /// Another epoch was committed since, or the storage was damaged or replaced.
    #[error("The newest epoch is not the expected one")]
    UnexpectedEpoch {
        /// The newest epoch, or `None` if there is none.
        latest: Option<Epoch>,
    },

    /// The newest epoch has the largest possible number.
    #[error("There are no epoch numbers left")]
    EpochsExhausted,

    /// A record is missing, malformed, or does not match the hash in its parent.
    #[error("The record /{epoch}/{position} is corrupt")]
    Corrupt {
        /// Epoch of the record.
        epoch: Epoch,
        /// Position of the record.
        position: Position,
    },

    /// The backend failed.
    #[error("The storage failed")]
    Storage(#[source] E),
}

/// Why an epoch could not be committed.
#[derive(Debug, Error)]
pub enum CommitError<E> {
    /// Another epoch was committed after this one was prepared. Prepare the updates again.
    #[error("Epoch {epoch} was already committed")]
    Conflict {
        /// The epoch that exists.
        epoch: Epoch,
    },

    /// The epoch was prepared on another tree, or the storage was damaged or replaced since.
    #[error("Epoch {epoch} does not follow the epoch in the storage")]
    UnexpectedRoot {
        /// The epoch that was not stored.
        epoch: Epoch,
    },

    /// The root tile of the previous epoch is malformed.
    #[error("The record /{epoch}/{position} is corrupt")]
    Corrupt {
        /// Epoch of the record.
        epoch: Epoch,
        /// Position of the record.
        position: Position,
    },

    /// The backend failed. The epoch can be stored or not.
    #[error("The storage failed")]
    Storage(#[source] E),
}

/// Why a tile could not be read.
pub(crate) enum ReadError<E> {
    Corrupt { epoch: Epoch, position: Position },
    Storage(E),
}

impl<E> From<ReadError<E>> for LookupError<E> {
    fn from(error: ReadError<E>) -> Self {
        match error {
            ReadError::Corrupt { epoch, position } => Self::Corrupt { epoch, position },
            ReadError::Storage(error) => Self::Storage(error),
        }
    }
}

impl<E> From<ReadError<E>> for CommitError<E> {
    fn from(error: ReadError<E>) -> Self {
        match error {
            ReadError::Corrupt { epoch, position } => Self::Corrupt { epoch, position },
            ReadError::Storage(error) => Self::Storage(error),
        }
    }
}

impl<E> From<ReadError<E>> for PrepareError<E> {
    fn from(error: ReadError<E>) -> Self {
        match error {
            ReadError::Corrupt { epoch, position } => Self::Corrupt { epoch, position },
            ReadError::Storage(error) => Self::Storage(error),
        }
    }
}
