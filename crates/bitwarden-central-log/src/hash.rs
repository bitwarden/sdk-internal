use bitwarden_crypto_primitives::sha256;

pub(crate) const HASH_SIZE: usize = 32;
const LOG_ID_SIZE: usize = 16;

/// Separates the hashes of different structures.
#[derive(Clone, Copy)]
pub(crate) enum HashDomain {
    EmptyTree,
    Leaf,
    Node,
    Epoch,
}

impl HashDomain {
    // The terminating zero byte keeps one domain from being a prefix of another.
    fn prefix(self) -> &'static [u8] {
        match self {
            HashDomain::EmptyTree => b"bitwarden-central-log-v1-empty\0",
            HashDomain::Leaf => b"bitwarden-central-log-v1-leaf\0",
            HashDomain::Node => b"bitwarden-central-log-v1-node\0",
            HashDomain::Epoch => b"bitwarden-central-log-v1-epoch\0",
        }
    }
}

/// Returns `SHA-256(domain || parts)`.
pub(crate) fn hash(domain: HashDomain, parts: &[&[u8]]) -> [u8; HASH_SIZE] {
    sha256::digest(&[domain.prefix(), &parts.concat()].concat())
}

/// Defines a fixed-size byte string.
macro_rules! bytes_type {
    ($(#[$doc:meta])* $name:ident, $size:expr) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $size]);

        impl $name {
            /// Constructs the value from its raw bytes.
            pub const fn from_bytes(bytes: [u8; $size]) -> Self {
                Self(bytes)
            }

            /// Returns the raw bytes.
            pub const fn as_bytes(&self) -> &[u8; $size] {
                &self.0
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), hex::encode(self.0))
            }
        }
    };
}

bytes_type!(
    /// The key of an entry. Must be the output of a hash function, so that the tree is balanced.
    EntryKey,
    HASH_SIZE
);
bytes_type!(
    /// The value of an entry.
    EntryValue,
    HASH_SIZE
);
bytes_type!(
    /// The root hash of the tree. Commits to every entry.
    RootHash,
    HASH_SIZE
);
bytes_type!(
    /// The hash of an epoch. Commits to the epoch and every epoch before it.
    EpochHash,
    HASH_SIZE
);
bytes_type!(
    /// Identifies a central log, such as the one of a region or a self-hosted server.
    LogId,
    LOG_ID_SIZE
);

impl EpochHash {
    /// The previous epoch hash of the first epoch.
    pub(crate) const ZERO: Self = Self([0; HASH_SIZE]);
}
