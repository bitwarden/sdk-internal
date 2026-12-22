use bitwarden_crypto::SignedObject;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::{
    ActorId, MessageType, Visibility,
    encoding::{HASH_SIZE, HashDomain, decode, hash},
    message::InnerHash,
};

/// The version of the link and message structures.
pub(crate) const VERSION: u64 = 1;

/// The hash of an outer link. Commits to the link and every link before it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LinkHash(ByteArray<HASH_SIZE>);

impl LinkHash {
    /// The previous link hash of the genesis link.
    pub(crate) const ZERO: Self = Self(ByteArray::new([0; HASH_SIZE]));

    /// Constructs a hash from its raw bytes.
    pub fn from_bytes(bytes: [u8; HASH_SIZE]) -> Self {
        Self(ByteArray::new(bytes))
    }

    /// Returns the raw bytes of the hash.
    pub fn as_bytes(&self) -> &[u8; HASH_SIZE] {
        &self.0
    }

    pub(crate) fn of(encoded_outer: &[u8]) -> Self {
        Self::from_bytes(hash(HashDomain::OuterLink, encoded_outer))
    }
}

impl std::fmt::Debug for LinkHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LinkHash(")?;
        for byte in self.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

/// A position on an actor's trust log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Pin {
    /// The owner of the log.
    pub actor: ActorId,
    /// The sequence number of the pinned link.
    pub sequence: u64,
    /// The hash of the pinned link.
    pub hash: LinkHash,
}

/// A link as stored and served by the server.
#[derive(Clone, Debug, PartialEq)]
pub struct EncodedLink {
    /// The encoded outer link.
    pub outer: Vec<u8>,
    /// The signature over the hash of the outer link. `None` if it was not served.
    pub signature: Option<SignedObject>,
    /// The encoded inner message. `None` if it was not served.
    pub inner: Option<Vec<u8>>,
}

impl EncodedLink {
    /// Returns the sequence number, or `None` if the outer link cannot be decoded.
    pub(crate) fn sequence(&self) -> Option<u64> {
        decode::<OuterLink>(&self.outer).map(|outer| outer.sequence_number)
    }
}

/// Version, sequence number, previous link hash, inner message hash, type and visibility.
type OuterLinkWire = (u64, u64, LinkHash, InnerHash, MessageType, Visibility);

#[derive(Clone, Serialize, Deserialize)]
#[serde(from = "OuterLinkWire", into = "OuterLinkWire")]
pub(crate) struct OuterLink {
    pub(crate) version: u64,
    pub(crate) sequence_number: u64,
    pub(crate) previous_outer_link_hash: LinkHash,
    pub(crate) inner_message_hash: InnerHash,
    pub(crate) message_type: MessageType,
    pub(crate) visibility: Visibility,
}

impl From<OuterLinkWire> for OuterLink {
    fn from(wire: OuterLinkWire) -> Self {
        let (version, sequence_number, previous, inner, message_type, visibility) = wire;

        Self {
            version,
            sequence_number,
            previous_outer_link_hash: previous,
            inner_message_hash: inner,
            message_type,
            visibility,
        }
    }
}

impl From<OuterLink> for OuterLinkWire {
    fn from(outer: OuterLink) -> Self {
        (
            outer.version,
            outer.sequence_number,
            outer.previous_outer_link_hash,
            outer.inner_message_hash,
            outer.message_type,
            outer.visibility,
        )
    }
}
