//! An independent implementation of the wire format, used to build links the crate refuses to
//! build.

use bitwarden_crypto::{KeyId, SigningKey, SigningNamespace};
use bitwarden_crypto_primitives::sha256;
use bitwarden_trust_log::{ActorId, AddKeyBody, EncodedLink};
use ciborium::Value;
use serde_bytes::ByteArray;

const VERSION: u64 = 1;
const CREATION_TIME: u64 = 1_700_000_000_000;

pub const ADD_KEY: u16 = 0;
pub const REVOKE_KEY: u16 = 1;

/// The fields of an outer link, in wire order.
#[derive(Clone)]
pub struct Outer {
    pub version: u64,
    pub sequence: u64,
    pub previous: [u8; 32],
    pub inner_hash: [u8; 32],
    pub message_type: u16,
    pub visibility: u8,
}

pub fn encode(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).unwrap();
    bytes
}

fn uint(value: &Value) -> u64 {
    value.as_integer().unwrap().try_into().unwrap()
}

fn hash_field(value: &Value) -> [u8; 32] {
    value.as_bytes().unwrap().as_slice().try_into().unwrap()
}

impl Outer {
    pub fn parse(bytes: &[u8]) -> Self {
        let fields: Vec<Value> = ciborium::from_reader(bytes).unwrap();

        Self {
            version: uint(&fields[0]),
            sequence: uint(&fields[1]),
            previous: hash_field(&fields[2]),
            inner_hash: hash_field(&fields[3]),
            message_type: uint(&fields[4]).try_into().unwrap(),
            visibility: uint(&fields[5]).try_into().unwrap(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        encode(&Value::Array(vec![
            self.version.into(),
            self.sequence.into(),
            Value::Bytes(self.previous.to_vec()),
            Value::Bytes(self.inner_hash.to_vec()),
            self.message_type.into(),
            self.visibility.into(),
        ]))
    }
}

pub fn outer_hash(outer: &[u8]) -> [u8; 32] {
    sha256::digest(&[b"bitwarden-trust-log-v1-outer-link\0", outer].concat())
}

pub fn inner_hash(inner: &[u8]) -> [u8; 32] {
    sha256::digest(&[b"bitwarden-trust-log-v1-inner-message\0", inner].concat())
}

pub fn encode_inner(sequence: u64, message_type: u16, body: Vec<u8>) -> Vec<u8> {
    encode_inner_at(CREATION_TIME, sequence, message_type, body)
}

pub fn encode_inner_at(
    creation_time: u64,
    sequence: u64,
    message_type: u16,
    body: Vec<u8>,
) -> Vec<u8> {
    encode(&Value::Array(vec![
        VERSION.into(),
        sequence.into(),
        message_type.into(),
        creation_time.into(),
        Value::Bytes(body),
    ]))
}

pub fn sign(outer: Vec<u8>, inner: Vec<u8>, key: &SigningKey) -> EncodedLink {
    let hash = ByteArray::new(outer_hash(&outer));

    EncodedLink {
        outer,
        signature: Some(key.sign(&hash, &SigningNamespace::TrustLog).unwrap()),
        inner: Some(inner),
    }
}

/// Encodes the body of an `add_key` message.
pub fn add_key_body(body: &AddKeyBody, actor: Option<ActorId>) -> Vec<u8> {
    let actor = actor.map_or(Value::Null, |actor| {
        Value::Array(vec![
            u8::from(actor.kind).into(),
            Value::Bytes(actor.id.as_bytes().to_vec()),
        ])
    });

    encode(&Value::Array(vec![
        Value::Bytes(body.key_id.as_slice().to_vec()),
        Value::Bytes(body.thumbprint.as_bytes().to_vec()),
        u8::from(body.key_type).into(),
        u8::from(body.algorithm).into(),
        u8::from(body.scope).into(),
        actor,
    ]))
}

/// Encodes the body of a `revoke_key` message with the reason `rotation`.
pub fn revoke_key_body(key_id: &KeyId) -> Vec<u8> {
    encode(&Value::Array(vec![
        Value::Bytes(key_id.as_slice().to_vec()),
        0.into(),
    ]))
}

/// Signs a link that correctly follows `links`, without checking whether its content is allowed.
pub fn forge(
    links: &[EncodedLink],
    message_type: u16,
    visibility: u8,
    body: Vec<u8>,
    key: &SigningKey,
) -> EncodedLink {
    let sequence = links.len() as u64;
    let inner = encode_inner(sequence, message_type, body);

    let outer = Outer {
        version: VERSION,
        sequence,
        previous: links.last().map_or([0; 32], |link| outer_hash(&link.outer)),
        inner_hash: inner_hash(&inner),
        message_type,
        visibility,
    };
    sign(outer.encode(), inner, key)
}
