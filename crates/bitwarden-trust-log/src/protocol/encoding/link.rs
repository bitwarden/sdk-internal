use serde_bytes::ByteArray;

use super::{
    cbor::{DecodeError, decode_versioned, encode},
    domain::{HashDomain, hash},
};
use crate::protocol::{
    HASH_SIZE, Suite,
    log::{InnerHash, LinkHash, MessageType, OuterLink, Visibility},
};

const VERSION: u64 = 1;

/// Version, sequence number, previous link hash, inner message hash, type and visibility.
type OuterLinkWire = (
    u64,
    u64,
    ByteArray<HASH_SIZE>,
    ByteArray<HASH_SIZE>,
    u16,
    u8,
);

pub(crate) fn encode_outer_link(link: &OuterLink) -> Vec<u8> {
    let wire: OuterLinkWire = (
        VERSION,
        link.sequence_number,
        ByteArray::new(*link.previous_outer_link_hash.as_bytes()),
        ByteArray::new(*link.inner_message_hash.as_bytes()),
        link.message_type.0,
        link.visibility.into(),
    );
    encode(&wire)
}

pub(crate) fn decode_outer_link(bytes: &[u8]) -> Result<OuterLink, DecodeError> {
    let (_, sequence_number, previous, inner, message_type, visibility): OuterLinkWire =
        decode_versioned(bytes, VERSION)?;

    Ok(OuterLink {
        sequence_number,
        previous_outer_link_hash: LinkHash::from_bytes(previous.into_array()),
        inner_message_hash: InnerHash::from_bytes(inner.into_array()),
        message_type: MessageType(message_type),
        visibility: Visibility::try_from(visibility).map_err(|_| DecodeError::Malformed)?,
    })
}

pub(crate) fn outer_link_hash<S: Suite>(encoded: &[u8]) -> LinkHash {
    LinkHash::from_bytes(hash::<S>(HashDomain::OuterLink, &[encoded]))
}
