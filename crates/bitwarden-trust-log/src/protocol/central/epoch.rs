use chrono::{DateTime, TimeDelta, Utc};

use super::{EpochHash, LogId, RootHash};
use crate::protocol::{
    Suite,
    encoding::{decode_epoch, encode_epoch, epoch_hash},
};

/// How far the clock of the server may be ahead of the clock of an auditor.
pub(crate) const MAX_CLOCK_SKEW: TimeDelta = TimeDelta::minutes(5);

/// A published version of the central log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epoch {
    /// The central log.
    pub log_id: LogId,
    /// The position of the epoch. The first epoch is 0.
    pub number: u64,
    /// The hash of the epoch before it.
    pub previous: EpochHash,
    /// The root hash of the tree with the entries of this and all earlier epochs.
    pub root: RootHash,
    /// When the server created the epoch, in milliseconds since the Unix epoch.
    pub timestamp: u64,
}

impl Epoch {
    /// Returns the hash auditors sign.
    pub fn hash<S: Suite>(&self) -> EpochHash {
        epoch_hash::<S>(self)
    }

    /// Encodes the epoch as a deterministic CBOR array.
    pub fn to_bytes(&self) -> Vec<u8> {
        encode_epoch(self)
    }

    /// Decodes an epoch. Returns `None` unless the bytes are its deterministic encoding.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        decode_epoch(bytes)
    }
}

/// An epoch with the signatures of auditors. Check them with
/// [`Quorum::is_met`](super::Quorum::is_met).
#[derive(Clone, Debug, PartialEq)]
pub struct SignedEpoch<S: Suite> {
    /// The epoch.
    pub epoch: Epoch,
    /// Signatures over the hash of the epoch.
    pub signatures: Vec<S::Signature>,
}

/// Returns the time in milliseconds since the Unix epoch.
pub(crate) fn to_timestamp(time: DateTime<Utc>) -> u64 {
    u64::try_from(time.timestamp_millis()).unwrap_or(0)
}
