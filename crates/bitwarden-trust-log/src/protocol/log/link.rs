use bitwarden_crypto::SignedObject;

use super::{ActorId, InnerHash, MessageType, Visibility};
use crate::protocol::{
    bytes::{HASH_SIZE, bytes_type},
    encoding::decode_outer_link,
};

bytes_type!(
    /// The hash of an outer link. Commits to the link and every link before it.
    pub LinkHash,
    HASH_SIZE
);

impl LinkHash {
    /// The previous link hash of the genesis link.
    pub(crate) const ZERO: Self = Self([0; HASH_SIZE]);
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
        decode_outer_link(&self.outer)
            .ok()
            .map(|outer| outer.sequence_number)
    }
}

pub(crate) struct OuterLink {
    pub(crate) sequence_number: u64,
    pub(crate) previous_outer_link_hash: LinkHash,
    pub(crate) inner_message_hash: InnerHash,
    pub(crate) message_type: MessageType,
    pub(crate) visibility: Visibility,
}
