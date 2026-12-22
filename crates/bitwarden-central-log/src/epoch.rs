use bitwarden_crypto::SignedObject;
use chrono::{DateTime, TimeDelta, Utc};
use serde_bytes::ByteArray;

use crate::{
    EpochHash, LogId, RootHash,
    hash::{HashDomain, hash},
};

/// The version of the epoch structure.
const VERSION: u64 = 1;

/// How far the clock of the server may be ahead of the clock of an auditor.
pub(crate) const MAX_CLOCK_SKEW: TimeDelta = TimeDelta::minutes(5);

/// Version, log id, number, previous epoch hash, root hash and time.
type EpochWire = (u64, ByteArray<16>, u64, ByteArray<32>, ByteArray<32>, u64);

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
    pub fn hash(&self) -> EpochHash {
        EpochHash::from_bytes(hash(HashDomain::Epoch, &[&self.to_bytes()]))
    }

    /// Encodes the epoch as a deterministic CBOR array.
    pub fn to_bytes(&self) -> Vec<u8> {
        let wire: EpochWire = (
            VERSION,
            ByteArray::new(*self.log_id.as_bytes()),
            self.number,
            ByteArray::new(*self.previous.as_bytes()),
            ByteArray::new(*self.root.as_bytes()),
            self.timestamp,
        );

        let mut bytes = Vec::new();
        ciborium::into_writer(&wire, &mut bytes).expect("Writing to a vector does not fail");
        bytes
    }

    /// Decodes an epoch. Returns `None` unless the bytes are its deterministic encoding.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (version, log_id, number, previous, root, timestamp): EpochWire =
            ciborium::from_reader(bytes).ok()?;
        if version != VERSION {
            return None;
        }

        let epoch = Self {
            log_id: LogId::from_bytes(log_id.into_array()),
            number,
            previous: EpochHash::from_bytes(previous.into_array()),
            root: RootHash::from_bytes(root.into_array()),
            timestamp,
        };
        (epoch.to_bytes() == bytes).then_some(epoch)
    }
}

/// An epoch with the signatures of auditors. Check them with
/// [`Quorum::is_met`](crate::Quorum::is_met).
#[derive(Clone, Debug, PartialEq)]
pub struct SignedEpoch {
    /// The epoch.
    pub epoch: Epoch,
    /// Signatures over the hash of the epoch.
    pub signatures: Vec<SignedObject>,
}

/// Returns the time in milliseconds since the Unix epoch.
pub(crate) fn to_timestamp(time: DateTime<Utc>) -> u64 {
    u64::try_from(time.timestamp_millis()).unwrap_or(0)
}
