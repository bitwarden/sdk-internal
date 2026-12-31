use bitwarden_crypto_primitives::sha3_256::Sha3_256;

use crate::{
    Epoch, RootHash,
    hash::{HASH_LEN, hash_type},
};

hash_type! {
    /// Hash that identifies an epoch, and commits to its root hash and the one before.
    EpochHash
}

/// Everything that an [`EpochHash`] commits to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochHeader {
    /// Number of the epoch.
    pub epoch: Epoch,
    /// Root hash of the epoch.
    pub root_hash: RootHash,
    /// Root hash of the epoch before, or [`EpochHeader::NO_PREVIOUS`] for the first epoch.
    pub previous_root_hash: RootHash,
}

impl EpochHeader {
    /// Previous root hash of the first epoch: 32 zero bytes.
    pub const NO_PREVIOUS: RootHash = RootHash([0; HASH_LEN]);

    /// Returns `SHA3-256(epoch ‖ root_hash ‖ previous_root_hash)`, with a big-endian `uint64`.
    pub fn hash(&self) -> EpochHash {
        let mut hasher = Sha3_256::new();
        hasher.update(&self.epoch.number().to_be_bytes());
        hasher.update(self.root_hash.as_bytes());
        hasher.update(self.previous_root_hash.as_bytes());

        EpochHash(hasher.finalize())
    }
}
