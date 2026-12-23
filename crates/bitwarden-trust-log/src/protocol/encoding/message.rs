use bitwarden_crypto::CoseKeyThumbprint;
use serde_bytes::{ByteArray, ByteBuf};
use uuid::Uuid;

use super::{
    cbor::{DecodeError, decode, decode_versioned, encode},
    domain::{HashDomain, hash},
};
use crate::protocol::{
    bytes::HASH_SIZE,
    log::{
        ActorId, AddKeyBody, Body, InnerHash, InnerMessage, Message, MessageType, RevokeKeyBody,
    },
};

const VERSION: u64 = 1;
const KEY_ID_SIZE: usize = 16;

/// Version, sequence number, message type, creation time and encoded body.
type InnerMessageWire = (u64, u64, u16, u64, ByteBuf);

/// Kind and id.
pub(super) type ActorWire = (u8, Uuid);

/// Key id, thumbprint, type, algorithm, scope, and the log's actor on the genesis link.
type AddKeyWire = (
    ByteArray<KEY_ID_SIZE>,
    ByteArray<HASH_SIZE>,
    u8,
    u8,
    u8,
    Option<ActorWire>,
);

/// Key id and reason.
type RevokeKeyWire = (ByteArray<KEY_ID_SIZE>, u8);

pub(crate) fn encode_inner_message(message: &InnerMessage) -> Vec<u8> {
    let wire: InnerMessageWire = (
        VERSION,
        message.sequence_number,
        message.message_type.0,
        message.creation_time,
        ByteBuf::from(message.body.as_slice()),
    );
    encode(&wire)
}

pub(crate) fn decode_inner_message(bytes: &[u8]) -> Result<InnerMessage, DecodeError> {
    let (_, sequence_number, message_type, creation_time, body): InnerMessageWire =
        decode_versioned(bytes, VERSION)?;

    Ok(InnerMessage {
        sequence_number,
        message_type: MessageType(message_type),
        creation_time,
        body: body.into_vec(),
    })
}

pub(crate) fn inner_message_hash(encoded: &[u8]) -> InnerHash {
    InnerHash::from_bytes(hash(HashDomain::InnerMessage, &[encoded]))
}

/// Encodes the body of a message. Applications encode their bodies themselves.
pub(crate) fn encode_body(body: &Body) -> Vec<u8> {
    match &body.message {
        Message::AddKey(add) => {
            let wire: AddKeyWire = (
                ByteArray::new(add.key_id.clone().into()),
                ByteArray::new(*add.thumbprint.as_bytes()),
                add.key_type.into(),
                add.algorithm.into(),
                add.scope.into(),
                body.genesis_actor.map(actor_wire),
            );
            encode(&wire)
        }
        Message::RevokeKey(revoke) => {
            let wire: RevokeKeyWire = (
                ByteArray::new(revoke.key_id.clone().into()),
                revoke.reason.into(),
            );
            encode(&wire)
        }
        Message::Application { body, .. } => body.clone(),
    }
}

pub(crate) fn decode_body(message_type: MessageType, bytes: Vec<u8>) -> Option<Body> {
    match message_type {
        MessageType::ADD_KEY => decode_add_key(&bytes),
        MessageType::REVOKE_KEY => {
            let (key_id, reason): RevokeKeyWire = decode(&bytes)?;

            Some(Body {
                message: Message::RevokeKey(RevokeKeyBody {
                    key_id: key_id.into_array().into(),
                    reason: reason.try_into().ok()?,
                }),
                genesis_actor: None,
            })
        }
        message_type => Some(Body {
            message: Message::Application {
                message_type,
                body: bytes,
            },
            genesis_actor: None,
        }),
    }
}

fn decode_add_key(bytes: &[u8]) -> Option<Body> {
    let (key_id, thumbprint, key_type, algorithm, scope, actor): AddKeyWire = decode(bytes)?;
    let genesis_actor = match actor {
        Some(actor) => Some(decode_actor(actor)?),
        None => None,
    };

    Some(Body {
        message: Message::AddKey(AddKeyBody {
            key_id: key_id.into_array().into(),
            thumbprint: CoseKeyThumbprint::from_bytes(thumbprint.into_array()),
            key_type: key_type.try_into().ok()?,
            algorithm: algorithm.try_into().ok()?,
            scope: scope.try_into().ok()?,
        }),
        genesis_actor,
    })
}

pub(super) fn actor_wire(actor: ActorId) -> ActorWire {
    (actor.kind.into(), actor.id)
}

fn decode_actor((kind, id): ActorWire) -> Option<ActorId> {
    Some(ActorId {
        kind: kind.try_into().ok()?,
        id,
    })
}
