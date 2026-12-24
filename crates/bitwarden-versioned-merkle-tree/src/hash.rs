use std::{fmt, sync::LazyLock};

use bitwarden_crypto_primitives::sha3_256::{DIGEST_LEN, Sha3_256};

const KEY_DOMAIN: &str = "bitwarden-vmt-v1-key";
const LEAF_DOMAIN: &str = "bitwarden-vmt-v1-leaf";
const NODE_DOMAIN: &str = "bitwarden-vmt-v1-node";
const EMPTY_DOMAIN: &str = "bitwarden-vmt-v1-empty";
const RECORD_DOMAIN: &str = "bitwarden-vmt-v1-record";

const DOMAIN_END: u8 = 0;

pub(crate) const HASH_LEN: usize = DIGEST_LEN;
pub(crate) type Hash = [u8; HASH_LEN];

/// Hash of a subtree without any keys.
pub(crate) static EMPTY: LazyLock<Hash> = LazyLock::new(|| tagged(EMPTY_DOMAIN, &[]));

/// Defines a public 32-byte hash.
macro_rules! hash_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub(crate) [u8; $crate::hash::HASH_LEN]);

        impl $name {
            /// Returns the bytes of the hash.
            pub fn as_bytes(&self) -> &[u8; $crate::hash::HASH_LEN] {
                &self.0
            }
        }

        impl From<[u8; $crate::hash::HASH_LEN]> for $name {
            fn from(bytes: [u8; $crate::hash::HASH_LEN]) -> Self {
                Self(bytes)
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "("))?;
                $crate::hash::write_hex(f, &self.0)?;
                f.write_str(")")
            }
        }
    };
}
pub(crate) use hash_type;

hash_type! {
    /// Hash of the state of a key, computed by the caller.
    ValueHash
}

hash_type! {
    /// Hash of all keys and values of an epoch.
    RootHash
}

pub(crate) fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
}

pub(crate) fn key_hash(key: &[u8]) -> Hash {
    tagged(KEY_DOMAIN, &[key])
}

pub(crate) fn leaf_hash(key_hash: &Hash, value: &ValueHash) -> Hash {
    tagged(LEAF_DOMAIN, &[key_hash, value.as_bytes()])
}

pub(crate) fn node_hash(left: &Hash, right: &Hash) -> Hash {
    tagged(NODE_DOMAIN, &[left, right])
}

/// Hash of a stored tile, for its checksum. Not part of the tree.
pub(crate) fn record_hash(body: &[u8]) -> Hash {
    tagged(RECORD_DOMAIN, &[body])
}

fn tagged(domain: &str, parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha3_256::new();
    hasher.update(domain.as_bytes());
    hasher.update(&[DOMAIN_END]);

    for part in parts {
        hasher.update(part);
    }

    hasher.finalize()
}
