use bitwarden_crypto_primitives::sha256;

use crate::protocol::bytes::HASH_SIZE;

/// Separates the hashes of different structures.
#[derive(Clone, Copy)]
pub(super) enum HashDomain {
    OuterLink,
    InnerMessage,
    CentralLogEntry,
    EmptyTree,
    Leaf,
    Node,
    Epoch,
}

impl HashDomain {
    // The terminating zero byte keeps one domain from being a prefix of another.
    fn prefix(self) -> &'static [u8] {
        match self {
            HashDomain::OuterLink => b"bitwarden-trust-log-v1-outer-link\0",
            HashDomain::InnerMessage => b"bitwarden-trust-log-v1-inner-message\0",
            HashDomain::CentralLogEntry => b"bitwarden-trust-log-v1-central-log-entry\0",
            HashDomain::EmptyTree => b"bitwarden-central-log-v1-empty\0",
            HashDomain::Leaf => b"bitwarden-central-log-v1-leaf\0",
            HashDomain::Node => b"bitwarden-central-log-v1-node\0",
            HashDomain::Epoch => b"bitwarden-central-log-v1-epoch\0",
        }
    }
}

/// Returns `SHA-256(domain || parts)`.
pub(super) fn hash(domain: HashDomain, parts: &[&[u8]]) -> [u8; HASH_SIZE] {
    sha256::digest(&[domain.prefix(), &parts.concat()].concat())
}
