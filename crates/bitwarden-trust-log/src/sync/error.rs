use thiserror::Error;

use crate::{AppendError, VerifyError};

type Source = Box<dyn std::error::Error + Send + Sync>;

/// The server could not be reached, or gave no usable answer.
#[derive(Debug, Error)]
#[error("The trust log server request failed: {0}")]
pub struct RemoteError(#[source] Source);

impl RemoteError {
    /// Wraps the error of an implementation.
    pub fn new(source: impl Into<Source>) -> Self {
        Self(source.into())
    }
}

/// Stored state could not be read or written.
#[derive(Debug, Error)]
#[error("The trust log storage failed: {0}")]
pub struct StorageError(#[source] Source);

impl StorageError {
    /// Wraps the error of an implementation.
    pub fn new(source: impl Into<Source>) -> Self {
        Self(source.into())
    }
}

/// A session ended without a result.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    /// The served or stored log is invalid.
    #[error(transparent)]
    Verify(#[from] VerifyError),
    /// Another link took the position. The message was not appended.
    #[error("Another link was appended first")]
    Conflict,
    /// The server refused the link. The message was not appended.
    #[error("The server refused the link")]
    Rejected,
    /// The server did not confirm the link. It stays stored, and the next pull settles it.
    #[error("The server did not confirm the link")]
    Unconfirmed,
    /// A message from an earlier append is not settled. Pull to settle it.
    #[error("An earlier message is not settled")]
    Unsettled,
    /// A genesis link cannot be appended to an existing log.
    #[error("The actor already has a trust log")]
    LogExists,
    /// A message needs an existing log.
    #[error("The actor has no trust log")]
    LogMissing,
    /// The public key of an added signature key is missing, does not match, or is not needed.
    #[error("The public key does not match the message")]
    KeyMismatch,
    /// The stored pending link cannot be read.
    #[error("The stored pending link cannot be read")]
    InvalidPending,
    /// The event does not answer the last command.
    #[error("The event does not answer the last command")]
    UnexpectedEvent,
}

/// A log could not be synchronized.
#[derive(Debug, Error)]
pub enum SyncError {
    /// The log could not be fetched.
    #[error(transparent)]
    Remote(#[from] RemoteError),
    /// Stored state could not be read or written.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The link could not be signed.
    #[error(transparent)]
    Append(#[from] AppendError),
    /// The session ended without a result.
    #[error(transparent)]
    Session(#[from] SessionError),
}
