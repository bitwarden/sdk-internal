use crate::protocol::bytes::{HASH_SIZE, bytes_type};

pub(crate) const LOG_ID_SIZE: usize = 16;

bytes_type!(
    /// The key of an entry. Must be the output of a hash function, so that the tree is balanced.
    pub EntryKey,
    HASH_SIZE
);
bytes_type!(
    /// The value of an entry.
    pub EntryValue,
    HASH_SIZE
);
bytes_type!(
    /// The root hash of the tree. Commits to every entry.
    pub RootHash,
    HASH_SIZE
);
bytes_type!(
    /// The hash of an epoch. Commits to the epoch and every epoch before it.
    pub EpochHash,
    HASH_SIZE
);
bytes_type!(
    /// Identifies a central log, such as the one of a region or a self-hosted server.
    pub LogId,
    LOG_ID_SIZE
);

impl EpochHash {
    /// The previous epoch hash of the first epoch.
    pub(crate) const ZERO: Self = Self([0; HASH_SIZE]);
}
