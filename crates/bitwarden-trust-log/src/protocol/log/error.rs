use thiserror::Error;

use super::{MessageType, key_set::KeySetError};
use crate::protocol::{SignError, encoding::DecodeError};

/// A message type could not be registered.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RegistryError {
    /// The type is built in, or was registered before.
    #[error("Message type {0:?} is already registered")]
    AlreadyRegistered(MessageType),
}

/// A message could not be appended.
#[derive(Debug, Error)]
pub enum AppendError {
    /// The signing key is not a valid signature key of this log.
    #[error("The signing key is not valid on this trust log")]
    SignerNotValid,
    /// A key cannot sign its own revocation.
    #[error("A key cannot revoke itself")]
    SelfRevocation,
    /// The key is, or was, already on the log.
    #[error("The key was already added to this trust log")]
    KeyExists,
    /// The log has no valid key with this id.
    #[error("The trust log has no valid key with this id")]
    KeyNotFound,
    /// The algorithm of the key does not fit its use.
    #[error("The key is not supported on a trust log")]
    UnsupportedKey,
    /// The message type is not registered as an application type.
    #[error("Message type {0:?} is not a registered application type")]
    UnknownType(MessageType),
    /// The creation time is before the Unix epoch.
    #[error("The creation time is before the Unix epoch")]
    InvalidTime,
    /// The signing key could not be used.
    #[error(transparent)]
    Sign(#[from] SignError),
}

impl From<KeySetError> for AppendError {
    fn from(error: KeySetError) -> Self {
        match error {
            KeySetError::SignerNotValid => Self::SignerNotValid,
            KeySetError::SelfRevocation => Self::SelfRevocation,
            KeySetError::KeyExists => Self::KeyExists,
            KeySetError::KeyNotFound => Self::KeyNotFound,
            KeySetError::UnsupportedKey => Self::UnsupportedKey,
        }
    }
}

/// A trust log failed verification. The log is invalid from `sequence` onward.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("Trust log is invalid at link {sequence}: {reason:?}")]
pub struct VerifyError {
    /// The position of the first link that failed.
    pub sequence: u64,
    /// Why the link failed.
    pub reason: VerifyErrorReason,
}

/// Why a link failed verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyErrorReason {
    /// The log has no links.
    Empty,
    /// The outer link or inner message is not validly encoded.
    InvalidEncoding,
    /// The structure version is not implemented.
    UnsupportedVersion,
    /// The sequence number does not follow the previous link.
    SequenceGap,
    /// The link does not commit to the previous link.
    BrokenChain,
    /// The message type is not registered.
    UnknownType,
    /// The visibility is not the one registered for the message type.
    VisibilityMismatch,
    /// A required signature was not served.
    MissingSignature,
    /// The signature does not verify.
    InvalidSignature,
    /// The signer is not a valid signature key at this position.
    SignerNotValid,
    /// The public key of the signer was not provided.
    UnknownKey,
    /// The inner message is not the one the outer link commits to.
    InnerMismatch,
    /// An inner message the reader is entitled to was not served.
    MissingInner,
    /// The body is malformed, or not valid for the state of the log.
    InvalidBody,
    /// A key signed its own revocation.
    SelfRevocation,
    /// The log belongs to another actor.
    WrongActor,
    /// The log does not contain the pinned link.
    PinMismatch,
    /// No link with a verified signature is signed by a key of the [`Anchor`](super::Anchor).
    NotAnchored,
}

impl From<KeySetError> for VerifyErrorReason {
    fn from(error: KeySetError) -> Self {
        match error {
            KeySetError::SignerNotValid => Self::SignerNotValid,
            KeySetError::SelfRevocation => Self::SelfRevocation,
            KeySetError::KeyExists | KeySetError::KeyNotFound | KeySetError::UnsupportedKey => {
                Self::InvalidBody
            }
        }
    }
}

impl From<DecodeError> for VerifyErrorReason {
    fn from(error: DecodeError) -> Self {
        match error {
            DecodeError::UnsupportedVersion => Self::UnsupportedVersion,
            DecodeError::Malformed => Self::InvalidEncoding,
        }
    }
}
