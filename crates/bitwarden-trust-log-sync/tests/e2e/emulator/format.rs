//! Parses requests from their bytes, without the types of the client.
//!
//! Refs:
//! - JSON and query: `README.md`, "Endpoints"
//! - Links and messages: `bitwarden-trust-log/README.md`, "Choices the specification leaves open"
//! - Entries: `central-log.md`, "Entry"

use std::collections::BTreeSet;

use bitwarden_crypto::{
    CoseKeyBytes, CoseSerializable, CoseSign1Bytes, SignedObject, SigningNamespace, VerifyingKey,
};
use bitwarden_crypto_primitives::sha256;
use bitwarden_trust_log::{ActorId, ActorKind};
use ciborium::Value;
use data_encoding::BASE64;
use reqwest::{StatusCode, Url};
use serde_json::{Map, Value as Json};
use uuid::Uuid;

use crate::central::{EntryKey, EntryValue};

const VERSION: u64 = 1;
const ADD_KEY: u64 = 0;
const REVOKE_KEY: u64 = 1;
/// The key type of a signature key in an `add_key` body.
const SIGNATURE_KEY: u64 = 1;
/// The label of the key id in a COSE_Key.
/// Ref: <https://www.rfc-editor.org/rfc/rfc9052#section-7.1>
const COSE_KEY_ID_LABEL: i64 = 2;
const NO_PREVIOUS_LINK: Hash = [0; 32];

pub type Hash = [u8; 32];

/// A stored link.
#[derive(Clone)]
pub struct Link {
    pub outer: Vec<u8>,
    pub signature: Vec<u8>,
    pub inner: Vec<u8>,
}

impl Link {
    pub fn hash(&self) -> Hash {
        domain_hash("bitwarden-trust-log-v1-outer-link", &self.outer)
    }
}

/// The fields of an outer link the server uses.
pub struct Outer {
    pub sequence: u64,
    pub previous: Hash,
    inner_hash: Hash,
    pub message_type: u64,
    pub visibility: u64,
}

impl Outer {
    /// Parses `[version, sequence, previous, inner_hash, type, visibility]`.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let fields = parse_array(bytes)?;
        let [
            version,
            sequence,
            previous,
            inner_hash,
            message_type,
            visibility,
        ] = fields.as_slice()
        else {
            return None;
        };
        if uint(version)? != VERSION {
            return None;
        }

        Some(Self {
            sequence: uint(sequence)?,
            previous: hash(previous)?,
            inner_hash: hash(inner_hash)?,
            message_type: uint(message_type)?,
            visibility: uint(visibility)?,
        })
    }

    pub fn is_key_event(&self) -> bool {
        matches!(self.message_type, ADD_KEY | REVOKE_KEY)
    }
}

/// The body of a `POST`.
pub struct Upload {
    pub link: Link,
    pub outer: Outer,
    pub verifying_key: Option<Vec<u8>>,
}

impl Upload {
    /// Answers `400` to malformed JSON, and `422` to a link that cannot be on the log of `actor`.
    pub fn parse(actor: ActorId, body: &[u8]) -> Result<Self, StatusCode> {
        let mut json: Map<String, Json> =
            serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)?;
        let link = Link {
            outer: take_bytes(&mut json, "outer")?.ok_or(StatusCode::BAD_REQUEST)?,
            signature: take_bytes(&mut json, "signature")?.ok_or(StatusCode::BAD_REQUEST)?,
            inner: take_bytes(&mut json, "inner")?.ok_or(StatusCode::BAD_REQUEST)?,
        };
        let verifying_key = take_bytes(&mut json, "verifyingKey")?;
        if !json.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }

        let outer = Outer::parse(&link.outer).ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
        let added = check_inner(actor, &outer, &link.inner);
        let added = added.ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
        if added != verifying_key.as_deref().and_then(key_id) {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }

        Ok(Self {
            link,
            outer,
            verifying_key,
        })
    }

    /// Returns whether one of `keys` signed the hash of the outer link.
    pub fn is_signed_by(&self, keys: &[Vec<u8>]) -> bool {
        let signature = CoseSign1Bytes::from(self.link.signature.clone());
        let Ok(signature) = SignedObject::from_cose(&signature) else {
            return false;
        };
        let expected = Value::Bytes(self.link.hash().to_vec());

        keys.iter()
            .filter_map(|key| VerifyingKey::from_cose(&CoseKeyBytes::from(key.clone())).ok())
            .filter_map(|key| {
                let signed = signature.verify_and_unwrap(&key, &SigningNamespace::TrustLog);
                signed.ok()
            })
            .any(|signed: Value| signed == expected)
    }

    pub fn follows(&self, last: Option<&Link>) -> bool {
        self.outer.previous == last.map_or(NO_PREVIOUS_LINK, Link::hash)
    }
}

/// Checks `[version, sequence, type, creation_time, body]` against the outer link. Returns the id
/// of the signature key it adds, if any.
fn check_inner(actor: ActorId, outer: &Outer, bytes: &[u8]) -> Option<Option<Vec<u8>>> {
    let fields = parse_array(bytes)?;
    let [version, sequence, message_type, creation_time, body] = fields.as_slice() else {
        return None;
    };
    uint(creation_time)?;

    let is_bound = uint(version)? == VERSION
        && uint(sequence)? == outer.sequence
        && uint(message_type)? == outer.message_type
        && domain_hash("bitwarden-trust-log-v1-inner-message", bytes) == outer.inner_hash;
    if !is_bound {
        return None;
    }

    let is_genesis = outer.sequence == 0;
    if outer.message_type != ADD_KEY {
        return (!is_genesis).then_some(None);
    }

    // [key_id, thumbprint, key_type, algorithm, scope, actor]
    let body = parse_array(body.as_bytes()?)?;
    let [key_id, _, key_type, _, _, genesis_actor] = body.as_slice() else {
        return None;
    };
    let expected_actor = if is_genesis {
        encode_actor(actor)
    } else {
        Value::Null
    };
    if *genesis_actor != expected_actor {
        return None;
    }

    let key_id = key_id.as_bytes()?.clone();
    Some((uint(key_type)? == SIGNATURE_KEY).then_some(key_id))
}

/// The parameters of a `GET`.
pub struct Query {
    /// The message types of sparse replay. `None` for full replay.
    pub types: Option<BTreeSet<u64>>,
    pub prove_from: Option<u64>,
}

impl Query {
    pub fn parse(url: &Url) -> Result<Self, StatusCode> {
        let mut query = Self {
            types: None,
            prove_from: None,
        };

        for (name, value) in url.query_pairs() {
            let is_repeated = match name.as_ref() {
                "types" => query.types.replace(parse_types(&value)?).is_some(),
                "proveFrom" => query.prove_from.replace(parse_number(&value)?).is_some(),
                _ => return Err(StatusCode::BAD_REQUEST),
            };
            if is_repeated {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        Ok(query)
    }
}

fn parse_types(value: &str) -> Result<BTreeSet<u64>, StatusCode> {
    if value.is_empty() {
        return Ok(BTreeSet::new());
    }

    value.split(',').map(parse_number).collect()
}

fn parse_number(value: &str) -> Result<u64, StatusCode> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(StatusCode::BAD_REQUEST);
    }

    value.parse().map_err(|_| StatusCode::BAD_REQUEST)
}

/// Parses `{kind}` and `{id}`.
pub fn parse_actor(kind: &str, id: &str) -> Option<ActorId> {
    let kind = match kind {
        "user" => ActorKind::User,
        "organization" => ActorKind::Organization,
        "provider" => ActorKind::Provider,
        _ => return None,
    };
    let id = Uuid::parse_str(id).ok()?;

    Some(ActorId { kind, id })
}

/// Returns the entry of a link in the central log.
pub fn entry(actor: ActorId, sequence: u64, link: &Link) -> (EntryKey, EntryValue) {
    (
        entry_key(actor, sequence),
        EntryValue::from_bytes(link.hash()),
    )
}

pub fn entry_key(actor: ActorId, sequence: u64) -> EntryKey {
    let position = encode(&Value::Array(vec![encode_actor(actor), sequence.into()]));
    let hash = domain_hash("bitwarden-trust-log-v1-central-log-entry", &position);
    EntryKey::from_bytes(hash)
}

fn encode_actor(actor: ActorId) -> Value {
    let kind: u8 = match actor.kind {
        ActorKind::User => 0,
        ActorKind::Organization => 1,
        ActorKind::Provider => 2,
    };

    Value::Array(vec![
        kind.into(),
        Value::Bytes(actor.id.as_bytes().to_vec()),
    ])
}

/// Returns `SHA-256(domain || 0 || bytes)`.
fn domain_hash(domain: &str, bytes: &[u8]) -> Hash {
    sha256::digest(&[domain.as_bytes(), &[0], bytes].concat())
}

/// Removes a field with padded base64. `None` if it is absent.
fn take_bytes(json: &mut Map<String, Json>, field: &str) -> Result<Option<Vec<u8>>, StatusCode> {
    let Some(value) = json.remove(field) else {
        return Ok(None);
    };

    let text = value.as_str().ok_or(StatusCode::BAD_REQUEST)?;
    let bytes = BASE64.decode(text.as_bytes());
    bytes.map(Some).map_err(|_| StatusCode::BAD_REQUEST)
}

/// Reads the key id of a COSE_Key.
fn key_id(key: &[u8]) -> Option<Vec<u8>> {
    let key: Value = ciborium::from_reader(key).ok()?;
    let label = Value::from(COSE_KEY_ID_LABEL);

    let (_, key_id) = key.as_map()?.iter().find(|(name, _)| *name == label)?;
    key_id.as_bytes().cloned()
}

fn encode(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).unwrap();
    bytes
}

/// Decodes an array. Returns `None` unless the encoding is deterministic.
fn parse_array(bytes: &[u8]) -> Option<Vec<Value>> {
    let value: Value = ciborium::from_reader(bytes).ok()?;
    if encode(&value) != bytes {
        return None;
    }

    value.into_array().ok()
}

fn uint(value: &Value) -> Option<u64> {
    value.as_integer()?.try_into().ok()
}

fn hash(value: &Value) -> Option<Hash> {
    value.as_bytes()?.as_slice().try_into().ok()
}
