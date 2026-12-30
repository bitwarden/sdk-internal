//! Test vectors with the keys and signatures of the Bitwarden suite.
//!
//! `test-vectors/trust-log/README.md` describes `ml-dsa.json`. To print it with new signatures, run
//! `cargo test -p bitwarden-trust-log --test vectors generate -- --ignored --nocapture`.

#![allow(clippy::unwrap_used)]

#[path = "common/slots.rs"]
mod slots;

use std::collections::BTreeSet;

use bitwarden_crypto::{
    CoseKeyBytes, CoseSerializable, CoseSign1Bytes, KeyStore, SignedObject, SigningKey,
    SigningNamespace,
};
use bitwarden_trust_log::{
    ActorId, ActorKind, Anchor, ContextKey, EncodedLink, KeyScope, Message, MessageType, Registry,
    Replay, RevocationReason, RevokeKeyBody, TrustLog, Verifier, VerifyError, VerifyErrorReason,
    Visibility, signature_key, sync::entry_key,
};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;
use slots::SimIds;
use uuid::Uuid;

const CREATION_TIME: i64 = 1_700_000_000;
const SET_FLAG: MessageType = MessageType(1000);
const ADD_MEMBER: MessageType = MessageType(1001);
const FLAG_BODY: &[u8] = b"flag";
const MEMBER_BODY: &[u8] = b"member";
const PUBLIC: u8 = 0;

const INVALID_CASES: [&str; 7] = [
    "revokedSigner",
    "selfRevocation",
    "invalidSignature",
    "brokenChain",
    "visibilityMismatch",
    "innerMismatch",
    "invalidEncoding",
];
const VECTORS: &str = include_str!("../../../test-vectors/trust-log/ml-dsa.json");

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Vectors {
    description: String,
    actor: ActorModel,
    registry: Vec<RegisteredType>,
    signing_keys: [String; 2],
    links: Vec<LinkModel>,
    head_hash: String,
    cases: Cases,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActorModel {
    kind: String,
    id: Uuid,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegisteredType {
    message_type: u16,
    visibility: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LinkModel {
    outer: String,
    signature: Option<String>,
    inner: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Cases {
    invalid: Vec<InvalidCase>,
}

/// A link that is not valid after the links of the log.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InvalidCase {
    name: String,
    description: String,
    input: InvalidInput,
    expected: Failure,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InvalidInput {
    link: LinkModel,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Failure {
    sequence: u64,
    reason: String,
}

/// Builds links the crate refuses to build.
mod wire {
    use bitwarden_crypto_primitives::sha256;
    use bitwarden_trust_log::KeyId;
    use ciborium::Value;

    use super::{ByteArray, CREATION_TIME, EncodedLink, SigningKey, SigningNamespace};

    const VERSION: u64 = 1;

    pub const REVOKE_KEY: u16 = 1;

    /// The fields of an outer link, in wire order.
    pub struct Outer {
        pub sequence: u64,
        pub previous: [u8; 32],
        pub inner_hash: [u8; 32],
        pub message_type: u16,
        pub visibility: u8,
    }

    impl Outer {
        pub fn encode(&self) -> Vec<u8> {
            encode(&Value::Array(vec![
                VERSION.into(),
                self.sequence.into(),
                Value::Bytes(self.previous.to_vec()),
                Value::Bytes(self.inner_hash.to_vec()),
                self.message_type.into(),
                self.visibility.into(),
            ]))
        }
    }

    fn encode(value: &Value) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::into_writer(value, &mut bytes).unwrap();
        bytes
    }

    fn outer_hash(outer: &[u8]) -> [u8; 32] {
        sha256::digest(&[b"bitwarden-trust-log-v1-outer-link\0", outer].concat())
    }

    fn inner_hash(inner: &[u8]) -> [u8; 32] {
        sha256::digest(&[b"bitwarden-trust-log-v1-inner-message\0", inner].concat())
    }

    /// Encodes the body of a `revoke_key` message with the reason `rotation`.
    pub fn revoke_key_body(key_id: &KeyId) -> Vec<u8> {
        encode(&Value::Array(vec![
            Value::Bytes(key_id.as_bytes().to_vec()),
            0.into(),
        ]))
    }

    /// Returns the outer link and the inner message that follow `links`.
    pub fn next(
        links: &[EncodedLink],
        message_type: u16,
        visibility: u8,
        body: Vec<u8>,
    ) -> (Outer, Vec<u8>) {
        let sequence = links.len() as u64;
        let inner = encode(&Value::Array(vec![
            VERSION.into(),
            sequence.into(),
            message_type.into(),
            (CREATION_TIME * 1000).into(),
            Value::Bytes(body),
        ]));

        let outer = Outer {
            sequence,
            previous: links.last().map_or([0; 32], |link| outer_hash(&link.outer)),
            inner_hash: inner_hash(&inner),
            message_type,
            visibility,
        };
        (outer, inner)
    }

    /// Signs a link that correctly follows `links`, without checking whether its content is
    /// allowed.
    pub fn forge(
        links: &[EncodedLink],
        message_type: u16,
        visibility: u8,
        body: Vec<u8>,
        key: &SigningKey,
    ) -> EncodedLink {
        let (outer, inner) = next(links, message_type, visibility, body);
        let outer = outer.encode();
        let hash = ByteArray::new(outer_hash(&outer));

        EncodedLink {
            outer,
            signature: Some(key.sign(&hash, &SigningNamespace::TrustLog).unwrap()),
            inner: Some(inner),
        }
    }
}

fn vectors() -> Vectors {
    serde_json::from_str(VECTORS).unwrap()
}

fn actor() -> ActorId {
    let actor = vectors().actor;
    assert_eq!(actor.kind, "organization");

    ActorId {
        kind: ActorKind::Organization,
        id: actor.id,
    }
}

fn registry() -> Registry {
    vectors()
        .registry
        .iter()
        .fold(Registry::new(), |registry, registered| {
            let visibility = match registered.visibility.as_str() {
                "public" => Visibility::Public,
                "privileged" => Visibility::Privileged,
                other => panic!("Unknown visibility {other}"),
            };
            registry
                .register(MessageType(registered.message_type), visibility)
                .unwrap()
        })
}

/// Returns the key added by the genesis link and revoked by link 3, and the one added by link 1.
fn signing_keys() -> [SigningKey; 2] {
    vectors()
        .signing_keys
        .map(|key| SigningKey::from_cose(&CoseKeyBytes::from(hex::decode(key).unwrap())).unwrap())
}

fn parse_link(link: &LinkModel) -> EncodedLink {
    let signature = link.signature.as_ref().map(|signature| {
        let bytes = CoseSign1Bytes::from(hex::decode(signature).unwrap());
        SignedObject::from_cose(&bytes).unwrap()
    });

    EncodedLink {
        outer: hex::decode(&link.outer).unwrap(),
        inner: link.inner.as_ref().map(|inner| hex::decode(inner).unwrap()),
        signature,
    }
}

fn format_link(link: &EncodedLink) -> LinkModel {
    LinkModel {
        outer: hex::encode(&link.outer),
        signature: link
            .signature
            .as_ref()
            .map(|signature| hex::encode(signature.to_cose())),
        inner: link.inner.as_ref().map(hex::encode),
    }
}

/// Returns `add_key` (genesis), `add_key`, `set_flag`, `revoke_key` and `add_member`. The first key
/// signs links 0 to 2, the second key links 3 and 4.
fn valid_log() -> Vec<EncodedLink> {
    vectors().links.iter().map(parse_link).collect()
}

fn verify(
    links: &[EncodedLink],
    replay: Replay,
    entitlement: Visibility,
) -> Result<TrustLog, VerifyError> {
    let keys = signing_keys().map(|key| key.to_verifying_key());

    Verifier {
        actor: actor(),
        registry: &registry(),
        keys: &keys,
        entitlement,
        pin: None,
        anchor: Anchor::FirstContact,
    }
    .verify(links, replay)
}

/// Builds the valid log through the public API.
fn build_valid_log() -> (TrustLog, Vec<EncodedLink>) {
    let store = KeyStore::<SimIds>::default();
    let mut ctx = store.context_mut();
    let [first, second] = signing_keys();
    let first_body = signature_key(&first.to_verifying_key(), KeyScope::Default).unwrap();
    let second_body = signature_key(&second.to_verifying_key(), KeyScope::Default).unwrap();
    let keys = [first, second].map(|key| ctx.add_local_signing_key(key));
    let [first, second] = keys.map(|key| ContextKey::new(&ctx, key));
    let now = DateTime::from_timestamp(CREATION_TIME, 0).unwrap();

    let messages = [
        (Message::AddKey(second_body), &first),
        (
            Message::Application {
                message_type: SET_FLAG,
                body: FLAG_BODY.to_vec(),
            },
            &first,
        ),
        (
            Message::RevokeKey(RevokeKeyBody {
                key_id: first_body.key_id,
                reason: RevocationReason::Rotation,
            }),
            &second,
        ),
        (
            Message::Application {
                message_type: ADD_MEMBER,
                body: MEMBER_BODY.to_vec(),
            },
            &second,
        ),
    ];

    let (mut log, genesis) = TrustLog::create(actor(), &first, now).unwrap();
    let mut links = vec![genesis];
    for (message, signer) in messages {
        links.push(log.append(message, signer, now, &registry()).unwrap());
    }
    (log, links)
}

#[test]
fn valid_log_is_reproduced() {
    let (log, links) = build_valid_log();
    // Signatures are randomized.
    let unsigned = |links: Vec<EncodedLink>| -> Vec<_> {
        links
            .into_iter()
            .map(|link| (link.outer, link.inner))
            .collect()
    };

    assert_eq!(unsigned(links), unsigned(valid_log()));
    assert_eq!(hex::encode(log.head().hash.as_bytes()), vectors().head_hash);
}

#[test]
fn valid_log_verifies_in_full() {
    let log = verify(&valid_log(), Replay::Full, Visibility::Private).unwrap();
    assert_eq!(log, build_valid_log().0);
    assert_eq!(hex::encode(log.head().hash.as_bytes()), vectors().head_hash);
}

#[test]
fn valid_log_verifies_sparsely() {
    let mut links = valid_log();
    // `set_flag` is not requested.
    links[2].signature = None;
    links[2].inner = None;
    // `add_member` is requested, but may not be read. It is the head, so its signature is served.
    links[4].inner = None;

    let replay = Replay::Sparse {
        types: BTreeSet::from([ADD_MEMBER]),
    };
    let log = verify(&links, replay, Visibility::Public).unwrap();

    assert_eq!(hex::encode(log.head().hash.as_bytes()), vectors().head_hash);
    assert_eq!(log.keys(), build_valid_log().0.keys());
    let sequences: Vec<u64> = log
        .messages()
        .iter()
        .map(|(sequence, _)| *sequence)
        .collect();
    assert_eq!(sequences, [0, 1, 3]);
}

#[test]
fn invalid_links_are_rejected() {
    let cases = vectors().cases.invalid;
    let names: Vec<_> = cases.iter().map(|case| case.name.as_str()).collect();
    assert_eq!(names, INVALID_CASES);

    for case in cases {
        let mut links = valid_log();
        links.push(parse_link(&case.input.link));

        let error = verify(&links, Replay::Full, Visibility::Private).unwrap_err();
        assert_eq!(error.sequence, case.expected.sequence, "{}", case.name);
        assert_eq!(
            reason_name(error.reason),
            case.expected.reason,
            "{}",
            case.name
        );
    }
}

/// Returns the name of the variant in camel case.
fn reason_name(reason: VerifyErrorReason) -> String {
    let name = format!("{reason:?}");
    let (first, rest) = name.split_at(1);
    first.to_lowercase() + rest
}

#[test]
#[ignore = "Prints the test vectors"]
fn generate() {
    let (log, links) = build_valid_log();
    let [first, second] = signing_keys();
    let second_id = signature_key(&second.to_verifying_key(), KeyScope::Default)
        .unwrap()
        .key_id;

    let flag = |key: &SigningKey| wire::forge(&links, SET_FLAG.0, PUBLIC, FLAG_BODY.to_vec(), key);
    let edit_outer = |edit: fn(&mut wire::Outer)| {
        let (mut outer, inner) = wire::next(&links, SET_FLAG.0, PUBLIC, FLAG_BODY.to_vec());
        edit(&mut outer);
        EncodedLink {
            outer: outer.encode(),
            signature: None,
            inner: Some(inner),
        }
    };

    let self_revocation = wire::revoke_key_body(&second_id);

    let mut invalid_signature = flag(&second);
    invalid_signature.signature = links[4].signature.clone();

    let mut inner_mismatch = flag(&second);
    inner_mismatch.inner = links[4].inner.clone();
    inner_mismatch.signature = None;

    // Array header, version, then the sequence number 5 as a two-byte integer.
    let mut invalid_encoding = flag(&second);
    assert_eq!(invalid_encoding.outer[2], 5);
    invalid_encoding.outer.splice(2..3, [0x18, 5]);
    invalid_encoding.signature = None;

    let invalid = [
        ("revokedSigner", flag(&first)),
        (
            "selfRevocation",
            wire::forge(&links, wire::REVOKE_KEY, PUBLIC, self_revocation, &second),
        ),
        ("invalidSignature", invalid_signature),
        ("brokenChain", edit_outer(|outer| outer.previous = [1; 32])),
        (
            "visibilityMismatch",
            edit_outer(|outer| outer.visibility = 1),
        ),
        ("innerMismatch", inner_mismatch),
        ("invalidEncoding", invalid_encoding),
    ];

    let mut vectors = vectors();
    vectors.head_hash = hex::encode(log.head().hash.as_bytes());
    vectors.links = links.iter().map(format_link).collect();
    assert_eq!(vectors.cases.invalid.len(), invalid.len());
    for (case, (name, link)) in vectors.cases.invalid.iter_mut().zip(&invalid) {
        assert_eq!(case.name, *name);
        case.input.link = format_link(link);
    }
    println!("{}", serde_json::to_string_pretty(&vectors).unwrap());
}

/// The input is encoded by hand, and hashed with Python's hashlib.
#[test]
fn central_log_entry_key() {
    let actor = ActorId {
        kind: ActorKind::Organization,
        id: Uuid::from_u128(1),
    };

    assert_eq!(
        hex::encode(entry_key(actor, 5).as_bytes()),
        "94c699088cb9553d5d7c8bf2481927dc3b892e0fa98470335e279f57824411bf"
    );
}
