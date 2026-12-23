//! Writes the vectors. Links and proofs that the crate refuses to build are encoded here.

use std::{ops::RangeInclusive, path::Path};

use bitwarden_crypto_primitives::sha256;
use bitwarden_trust_log::protocol::{
    KeyId, KeyIdentity, Purpose, Thumbprint,
    central::{CentralLog, EntryKey, EntryValue, Epoch, EpochProof, LogId, Quorum, RootHash},
    log::{
        AddKeyBody, EncodedLink, KeyScope, KeyType, LinkHash, Message, MessageType,
        RevocationReason, RevokeKeyBody,
    },
    sync::{entry_key, entry_value},
};
use serde::Serialize;
use serde_bytes::ByteArray;
use uuid::Uuid;

use crate::{
    client::{self, PullResult},
    epochs::{self, AuditOutput, QuorumOutput, RefusalName},
    links::{self, AnchorModel, Append, ReplayModel},
    model::{
        Actor, ActorKindName, Case, ContradictionName, Entry, Hex, Link, QuorumErrorName,
        RegisteredType, UnprovenName, VerifyReasonName, VisibilityName, time,
    },
    suite::{Kind, TestKey, TestSignature, TestSuite},
    tree,
};

const ACTOR: Actor = Actor {
    kind: ActorKindName::Organization,
    id: Uuid::from_u128(0x3f2504e0_4f89_41d3_9a0c_0305e82c3301),
};
const OTHER_ACTOR: Actor = Actor {
    kind: ActorKindName::User,
    id: Uuid::from_u128(0x3f2504e0_4f89_41d3_9a0c_0305e82c3302),
};

const SET_FLAG: u16 = 1000;
const ADD_MEMBER: u16 = 1001;
const ADD_DEVICE: u16 = 1002;
const UNREGISTERED: u16 = 1003;
const REGISTRY: [RegisteredType; 3] = [
    RegisteredType {
        message_type: SET_FLAG,
        visibility: VisibilityName::Public,
    },
    RegisteredType {
        message_type: ADD_MEMBER,
        visibility: VisibilityName::Privileged,
    },
    RegisteredType {
        message_type: ADD_DEVICE,
        visibility: VisibilityName::Private,
    },
];

const VERSION: u64 = 1;
const PUBLIC: u8 = 0;
const PRIVILEGED: u8 = 1;
const ROTATION: u8 = 0;

const FIRST_KEY: u32 = 1;
const SECOND_KEY: u32 = 2;
const INVITE_KEY: u32 = 3;
const AUDITORS: [u32; 3] = [10, 11, 12];
const OTHER_KEY: u32 = 20;
const RENAMED_KEY_ID: [u8; 16] = [9; 16];
const UNKNOWN_ALGORITHM: u8 = 99;

const LINK_TIME: i64 = 1_800_000_000_000;
const EPOCH_TIME: i64 = LINK_TIME + HOUR;
const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const MAX_CLOCK_SKEW: i64 = 5 * MINUTE;
const MAX_AGE: i64 = 3 * HOUR;
const MAX_DELAY: i64 = 2 * HOUR;

const LOG_ID: [u8; 16] = [1; 16];
const OTHER_LOG_ID: [u8; 16] = [2; 16];

fn case<I, E>(name: &str, description: &str, input: I, expected: E) -> Case<I, E> {
    Case {
        name: name.to_owned(),
        description: description.to_owned(),
        input,
        expected,
    }
}

fn public_key(number: u32) -> Hex {
    Hex::new(TestKey::new(number).to_verifying_key().to_bytes())
}

fn public_keys(numbers: impl IntoIterator<Item = u32>) -> Vec<Hex> {
    numbers.into_iter().map(public_key).collect()
}

fn encode(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).unwrap();
    bytes
}

fn append(signer: u32, message: Message) -> Append {
    Append {
        signer: public_key(signer),
        time: LINK_TIME,
        message: (&message).into(),
    }
}

fn add_key(number: u32, scope: KeyScope) -> Message {
    let key = TestKey::new(number).to_verifying_key();
    Message::AddKey(AddKeyBody::signature_key::<TestSuite>(&key, scope).unwrap())
}

fn add_encryption_key() -> Message {
    let identity = KeyIdentity {
        key_id: KeyId::from_bytes([0xe0; 16]),
        thumbprint: Thumbprint::from_bytes([0xe1; 32]),
    };
    let body = AddKeyBody::encryption_key::<TestSuite>(identity, KeyScope::Default);
    Message::AddKey(body)
}

fn revoke_key(number: u32, reason: RevocationReason) -> Message {
    Message::RevokeKey(RevokeKeyBody {
        key_id: TestKey::new(number).id(),
        reason,
    })
}

fn application(message_type: u16, body: &str) -> Message {
    Message::Application {
        message_type: MessageType(message_type),
        body: body.as_bytes().to_vec(),
    }
}

fn genesis() -> Append {
    append(FIRST_KEY, add_key(FIRST_KEY, KeyScope::Default))
}

fn write(messages: &[Append]) -> Vec<Link> {
    links::write(ACTOR, &REGISTRY, messages).links
}

/// Every kind of message.
fn complete_log() -> Vec<Append> {
    let rotated = revoke_key(FIRST_KEY, RevocationReason::Rotation);
    let compromised = revoke_key(INVITE_KEY, RevocationReason::Compromise);

    vec![
        genesis(),
        append(FIRST_KEY, add_key(SECOND_KEY, KeyScope::Default)),
        append(FIRST_KEY, add_key(INVITE_KEY, KeyScope::InviteLink)),
        append(SECOND_KEY, add_encryption_key()),
        append(SECOND_KEY, rotated),
        append(SECOND_KEY, compromised),
        append(SECOND_KEY, application(SET_FLAG, "flag")),
        append(SECOND_KEY, application(ADD_MEMBER, "member")),
        append(SECOND_KEY, application(ADD_DEVICE, "device")),
    ]
}

/// The fields of an outer link, except the hash of the inner message.
struct Outer {
    version: u64,
    sequence: u64,
    previous: [u8; 32],
    message_type: u16,
    visibility: u8,
}

impl Outer {
    /// Returns the link that follows `links`.
    fn after(links: &[Link], message_type: u16) -> Self {
        Self {
            version: VERSION,
            sequence: links.len() as u64,
            previous: links.last().map_or([0; 32], |link| link_hash(&link.outer)),
            message_type,
            visibility: PUBLIC,
        }
    }

    /// Adds an inner message with this body, and signs the link.
    fn seal(&self, body: &[u8], signer: &TestKey) -> Link {
        let inner = encode(&(
            VERSION,
            self.sequence,
            self.message_type,
            LINK_TIME,
            serde_bytes::Bytes::new(body),
        ));
        let inner_hash =
            sha256::digest(&[b"bitwarden-trust-log-v1-inner-message\0", inner.as_slice()].concat());
        let outer = encode(&(
            self.version,
            self.sequence,
            ByteArray::new(self.previous),
            ByteArray::new(inner_hash),
            self.message_type,
            self.visibility,
        ));
        sign(Hex(outer), Hex(inner), signer)
    }
}

fn link_hash(outer: &Hex) -> [u8; 32] {
    sha256::digest(&[b"bitwarden-trust-log-v1-outer-link\0", outer.0.as_slice()].concat())
}

fn sign(outer: Hex, inner: Hex, signer: &TestKey) -> Link {
    let signature = signer.sign(Purpose::TrustLogLink, &link_hash(&outer));

    Link::from(&EncodedLink::<TestSuite> {
        outer: outer.0,
        signature: Some(signature),
        inner: Some(inner.0),
    })
}

fn flag_after(links: &[Link], signer: u32) -> Link {
    Outer::after(links, SET_FLAG).seal(b"flag", &TestKey::new(signer))
}

fn revocation_body(key_id: KeyId) -> Vec<u8> {
    encode(&(ByteArray::new(*key_id.as_bytes()), ROTATION))
}

/// The body of an `add_key` message for a signature key of scope `default`.
fn addition_body(key: &TestKey, algorithm: u8) -> Vec<u8> {
    encode(&(
        ByteArray::new(*key.id().as_bytes()),
        ByteArray::new(*key.thumbprint().as_bytes()),
        u8::from(KeyType::Signature),
        algorithm,
        u8::from(KeyScope::Default),
        None::<()>,
    ))
}

fn full_read(links: Vec<Link>) -> links::ReadInput {
    links::ReadInput {
        keys: public_keys([FIRST_KEY, SECOND_KEY, INVITE_KEY]),
        links,
        replay: ReplayModel::Full,
        entitlement: VisibilityName::Private,
        pin: None,
        anchor: AnchorModel::FirstContact,
    }
}

fn signed_by(numbers: impl IntoIterator<Item = u32>) -> AnchorModel {
    let thumbprints = numbers
        .into_iter()
        .map(|number| TestKey::new(number).thumbprint());
    AnchorModel::SignedBy(thumbprints.map(|key| Hex::new(key.as_bytes())).collect())
}

fn read_cases() -> Vec<Case<links::ReadInput, links::State>> {
    let complete = write(&complete_log());
    let short = write(&complete_log()[..2]);

    let mut sparse = links::ReadInput {
        replay: ReplayModel::Sparse {
            types: [ADD_MEMBER].into(),
        },
        ..full_read(complete.clone())
    };
    sparse.links[6].signature = None;
    sparse.links[6].inner = None;
    sparse.links[8].inner = None;

    let mut restricted = links::ReadInput {
        entitlement: VisibilityName::Public,
        ..full_read(complete.clone())
    };
    restricted.links[7].inner = None;
    restricted.links[8].inner = None;

    let pinned = links::ReadInput {
        pin: Some(links::PinModel {
            actor: ACTOR,
            sequence: 0,
            hash: Hex::new(link_hash(&short[0].outer)),
        }),
        // The key signs no link of this log.
        anchor: signed_by([SECOND_KEY]),
        ..full_read(short.clone())
    };
    let anchored = links::ReadInput {
        anchor: signed_by([OTHER_KEY, FIRST_KEY]),
        ..full_read(short)
    };

    let inputs = [
        (
            "full",
            "Every link is replayed by the owner of the log.",
            full_read(complete),
        ),
        (
            "sparse",
            "Only type 1001 is requested. Link 6 is served without signature and inner message. \
             Link 8 is the last one, so its signature is served.",
            sparse,
        ),
        (
            "restricted",
            "The reader may only read public messages, so links 7 and 8 are served without their \
             inner messages.",
            restricted,
        ),
        (
            "pinned",
            "The log contains the pinned link, and another one after it. The anchor is ignored.",
            pinned,
        ),
        (
            "anchored",
            "The second key of the anchor signed the links.",
            anchored,
        ),
    ];
    inputs
        .into_iter()
        .map(|(name, description, input)| {
            let state = links::State::from(&links::read(ACTOR, &REGISTRY, &input).unwrap());
            case(name, description, input, state)
        })
        .collect()
}

/// One link that does not follow the rules, after a valid genesis link.
fn invalid_link_cases() -> Vec<Case<links::ReadInput, links::Failure>> {
    use VerifyReasonName as Reason;

    let first = TestKey::new(FIRST_KEY);
    let second = TestKey::new(SECOND_KEY);
    let genesis_link = write(&[genesis()]);
    let member = write(&[
        genesis(),
        append(FIRST_KEY, application(ADD_MEMBER, "member")),
    ])
    .remove(1);
    let flag = flag_after(&genesis_link, FIRST_KEY);

    let after_genesis = |message_type| Outer::after(&genesis_link, message_type);
    let edited = |edit: fn(&mut Outer)| {
        let mut outer = after_genesis(SET_FLAG);
        edit(&mut outer);
        outer.seal(b"flag", &first)
    };
    let revocation = |key: &TestKey| {
        after_genesis(MessageType::REVOKE_KEY.0).seal(&revocation_body(key.id()), &first)
    };
    let unknown_algorithm = after_genesis(MessageType::ADD_KEY.0)
        .seal(&addition_body(&second, UNKNOWN_ALGORITHM), &first);
    let for_epoch = first.sign(Purpose::CentralLogEpoch, &link_hash(&flag.outer));

    let cases = [
        (
            "otherVersion",
            "The outer link has version 2.",
            edited(|outer| outer.version = 2),
            Reason::UnsupportedVersion,
        ),
        (
            "skippedNumber",
            "Sequence number 2 follows 0.",
            edited(|outer| outer.sequence = 2),
            Reason::SequenceGap,
        ),
        (
            "otherPreviousLink",
            "The link contains the hash of another link than the one before it.",
            edited(|outer| outer.previous = [1; 32]),
            Reason::BrokenChain,
        ),
        (
            "unregisteredType",
            "The message type 1003 is not in the registry.",
            edited(|outer| outer.message_type = UNREGISTERED),
            Reason::UnknownType,
        ),
        (
            "otherVisibility",
            "The visibility is privileged, but the type is registered as public.",
            edited(|outer| outer.visibility = PRIVILEGED),
            Reason::VisibilityMismatch,
        ),
        (
            "noSignature",
            "A link that is replayed was served without its signature.",
            Link {
                signature: None,
                ..flag.clone()
            },
            Reason::MissingSignature,
        ),
        (
            "signatureForEpoch",
            "The signature is made by the right key over the right hash, but for epochs.",
            Link {
                signature: Some(Hex::new(for_epoch.0)),
                ..flag.clone()
            },
            Reason::InvalidSignature,
        ),
        (
            "otherInnerMessage",
            "The inner message is not the one the outer link has the hash of.",
            Link {
                inner: member.inner.clone(),
                ..flag
            },
            Reason::InnerMismatch,
        ),
        (
            "withheldInnerMessage",
            "The reader may read the inner message, but it was not served.",
            Link {
                inner: None,
                ..member
            },
            Reason::MissingInner,
        ),
        (
            "revokesUnknownKey",
            "The revoked key was never added.",
            revocation(&second),
            Reason::InvalidBody,
        ),
        (
            "unknownAlgorithm",
            "The added key has algorithm 99, which the suite does not define.",
            unknown_algorithm,
            Reason::InvalidBody,
        ),
        (
            "revokesItself",
            "A key signs its own revocation.",
            revocation(&first),
            Reason::SelfRevocation,
        ),
    ];
    cases
        .into_iter()
        .map(|(name, description, link, reason)| {
            let links = [genesis_link.clone(), vec![link]].concat();
            let failure = links::Failure {
                sequence: 1,
                reason,
            };
            case(name, description, full_read(links), failure)
        })
        .collect()
}

fn invalid_log_cases() -> Vec<Case<links::ReadInput, links::Failure>> {
    use VerifyReasonName as Reason;

    let first = TestKey::new(FIRST_KEY);
    let genesis_link = write(&[genesis()]);
    let with_flag = [
        genesis_link.clone(),
        vec![flag_after(&genesis_link, FIRST_KEY)],
    ]
    .concat();

    // Array header, version, then the sequence number 0 as a two-byte integer.
    let mut long_integer = genesis_link[0].clone();
    long_integer.outer.0.splice(2..3, [0x18, 0]);
    let long_integer = sign(long_integer.outer, long_integer.inner.unwrap(), &first);

    let revoked = write(&[
        genesis(),
        append(FIRST_KEY, add_key(SECOND_KEY, KeyScope::Default)),
        append(
            SECOND_KEY,
            revoke_key(FIRST_KEY, RevocationReason::Rotation),
        ),
    ]);
    let signed_by_revoked = flag_after(&revoked, FIRST_KEY);

    let renamed = first.with_id(KeyId::from_bytes([0x77; 16]));
    let renamed =
        AddKeyBody::signature_key::<TestSuite>(&renamed.to_verifying_key(), KeyScope::Default)
            .unwrap();
    let renamed = encode(&(
        ByteArray::new(*renamed.key_id.as_bytes()),
        ByteArray::new(*renamed.thumbprint.as_bytes()),
        u8::from(renamed.key_type),
        renamed.algorithm.0,
        u8::from(renamed.scope),
        None::<()>,
    ));
    let returned =
        Outer::after(&revoked, MessageType::ADD_KEY.0).seal(&renamed, &TestKey::new(SECOND_KEY));

    let invited = write(&[
        genesis(),
        append(FIRST_KEY, add_key(INVITE_KEY, KeyScope::InviteLink)),
    ]);
    let signed_by_invite = flag_after(&invited, INVITE_KEY);

    let other_actor = links::write(OTHER_ACTOR, &REGISTRY, &[genesis()]).links;
    let other_pin = links::ReadInput {
        pin: Some(links::PinModel {
            actor: ACTOR,
            sequence: 1,
            hash: Hex(vec![1; 32]),
        }),
        ..full_read(with_flag)
    };
    let listed = write(&complete_log()[..2]);
    let listed_key = links::ReadInput {
        anchor: signed_by([SECOND_KEY]),
        ..full_read(listed)
    };
    let skipped = write(&[
        genesis(),
        append(FIRST_KEY, add_key(SECOND_KEY, KeyScope::Default)),
        append(SECOND_KEY, application(SET_FLAG, "flag")),
        append(FIRST_KEY, application(SET_FLAG, "flag")),
    ]);
    let skipped_signature = links::ReadInput {
        anchor: signed_by([SECOND_KEY]),
        replay: ReplayModel::Sparse { types: [].into() },
        ..full_read(skipped)
    };
    let without_key = links::ReadInput {
        keys: public_keys([SECOND_KEY]),
        ..full_read(genesis_link)
    };

    let cases = [
        (
            "empty",
            "The log has no links.",
            full_read(vec![]),
            0,
            Reason::Empty,
        ),
        (
            "longInteger",
            "The sequence number is encoded in more bytes than needed.",
            full_read(vec![long_integer]),
            0,
            Reason::InvalidEncoding,
        ),
        (
            "signedByRevokedKey",
            "The key that signs link 3 was revoked by link 2.",
            full_read([revoked.clone(), vec![signed_by_revoked]].concat()),
            3,
            Reason::SignerNotValid,
        ),
        (
            "signedByInviteKey",
            "The key that signs link 2 is on the log, but only for invite links.",
            full_read([invited, vec![signed_by_invite]].concat()),
            2,
            Reason::SignerNotValid,
        ),
        (
            "publicKeyNotServed",
            "The public key that signed the link was not served.",
            without_key,
            0,
            Reason::UnknownKey,
        ),
        (
            "revokedKeyReturns",
            "Link 3 adds the key that link 2 revoked, with another id and the same thumbprint.",
            full_read([revoked, vec![returned]].concat()),
            3,
            Reason::InvalidBody,
        ),
        (
            "logOfOtherActor",
            "The first link names another actor.",
            full_read(other_actor),
            0,
            Reason::WrongActor,
        ),
        (
            "otherPinnedLink",
            "The reader saw another link 1 before.",
            other_pin,
            1,
            Reason::PinMismatch,
        ),
        (
            "anchorOnlyListed",
            "Link 1 adds the key of the anchor, but the key signs no link.",
            listed_key,
            1,
            Reason::NotAnchored,
        ),
        (
            "anchorSignatureSkipped",
            "The key of the anchor signed only link 2, whose signature sparse replay does not \
             verify.",
            skipped_signature,
            3,
            Reason::NotAnchored,
        ),
    ];
    cases
        .into_iter()
        .map(|(name, description, input, sequence, reason)| {
            case(
                name,
                description,
                input,
                links::Failure { sequence, reason },
            )
        })
        .collect()
}

fn links_vectors() -> links::Vectors {
    let messages = complete_log();
    let written = links::write(ACTOR, &REGISTRY, &messages);
    let mut invalid = invalid_log_cases();
    invalid.extend(invalid_link_cases());

    links::Vectors {
        description: "Writing and verifying trust logs.".to_owned(),
        actor: ACTOR,
        registry: REGISTRY.to_vec(),
        cases: links::Cases {
            appends: vec![case(
                "everyMessage",
                "Adds keys of every type and scope, revokes keys for both reasons, and adds a \
                 message of each visibility.",
                links::AppendInput { messages },
                written,
            )],
            reads: read_cases(),
            invalid,
        },
    }
}

/// Returns the entry whose key is `first` followed by zeroes.
fn entry(first: u8) -> Entry {
    Entry {
        key: short_key(first),
        value: Hex(vec![first; 32]),
    }
}

fn short_key(first: u8) -> Hex {
    let mut key = vec![0; 32];
    key[0] = first;
    Hex(key)
}

fn four_entries() -> Vec<Entry> {
    [0x00, 0x80, 0xa0, 0xc0].map(entry).to_vec()
}

fn entry_cases() -> Vec<Case<tree::EntryInput, Entry>> {
    let link_hash = links::write(ACTOR, &REGISTRY, &[genesis()]).head_hash;
    let provider = Actor {
        kind: ActorKindName::Provider,
        ..ACTOR
    };

    let inputs = [
        (
            "organization",
            "The first link of an organization.",
            ACTOR,
            0,
        ),
        ("user", "The first link of a user.", OTHER_ACTOR, 0),
        (
            "provider",
            "A larger sequence number on the log of a provider.",
            provider,
            1000,
        ),
    ];
    inputs
        .into_iter()
        .map(|(name, description, actor, sequence)| {
            let input = tree::EntryInput {
                actor,
                sequence,
                link_hash: link_hash.clone(),
            };
            let key = entry_key::<TestSuite>(actor.id(), sequence);
            let expected = Entry {
                key: Hex::new(key.as_bytes()),
                value: link_hash.clone(),
            };
            case(name, description, input, expected)
        })
        .collect()
}

fn root_cases() -> Vec<Case<tree::RootInput, tree::RootOutput>> {
    let reversed = four_entries().into_iter().rev().collect();
    let mut last_bit = entry(0x00);
    last_bit.key.0[31] = 1;

    let inputs = [
        ("empty", "There are no entries.", vec![]),
        ("oneEntry", "The tree is a leaf.", vec![entry(0x00)]),
        (
            "fourEntries",
            "The keys differ in bits 0, 1 and 2.",
            four_entries(),
        ),
        (
            "otherOrder",
            "The entries of fourEntries in reverse order. The root hash is the same.",
            reversed,
        ),
        (
            "lastBit",
            "The keys differ in bit 255 only.",
            vec![entry(0x00), last_bit],
        ),
    ];
    inputs
        .into_iter()
        .map(|(name, description, entries)| {
            let root = tree::root(&entries);
            let input = tree::RootInput { entries };
            case(name, description, input, tree::RootOutput { root })
        })
        .collect()
}

fn proof_cases() -> Vec<Case<tree::ProofInput, tree::ProofOutput>> {
    let proof = |name: &str, description: &str, entries, covered: &[u8], lookups: &[u8]| {
        let input = tree::ProofInput {
            entries,
            covered: covered.iter().copied().map(short_key).collect(),
            lookups: lookups.iter().copied().map(short_key).collect(),
        };
        let output = tree::prove(&input);
        case(name, description, input, output)
    };

    vec![
        proof(
            "present",
            "Covers a key that has an entry.",
            four_entries(),
            &[0xa0],
            &[0x00, 0x80, 0xa0, 0xc0],
        ),
        proof(
            "absent",
            "Covers the key e0…, which has no entry. Its bits end at the leaf c0….",
            four_entries(),
            &[0xe0],
            &[0xe0, 0xc0, 0x80],
        ),
        proof(
            "twoKeys",
            "Covers two keys on different sides.",
            four_entries(),
            &[0x00, 0x80],
            &[0x00, 0x80, 0xa0],
        ),
        proof(
            "nothingCovered",
            "Covers no key. The proof is only the root hash.",
            four_entries(),
            &[],
            &[0x00],
        ),
        proof(
            "emptyTree",
            "The proof of the empty tree has no bytes, and covers every key.",
            vec![],
            &[0x00],
            &[0x00, 0x80],
        ),
    ]
}

fn malformed_proof_cases() -> Vec<Case<tree::MalformedInput, tree::MalformedOutput>> {
    let leaf = |first: u8| {
        let entry = entry(first);
        [vec![1], entry.key.0, entry.value.0].concat()
    };
    let same_bit = [vec![2, 1], vec![2, 1], leaf(0x00), leaf(0x40), leaf(0x40)];

    let inputs = [
        (
            "unknownNode",
            "The kind of the node is 3.",
            [vec![3], vec![0; 32]].concat(),
        ),
        (
            "truncated",
            "The hash misses its last byte.",
            [vec![0], vec![0; 31]].concat(),
        ),
        (
            "trailingByte",
            "A byte follows the tree.",
            [leaf(0x00), vec![0]].concat(),
        ),
        (
            "missingSide",
            "The inner node has no right side.",
            [vec![2, 0], leaf(0x00)].concat(),
        ),
        (
            "swappedSides",
            "The left leaf belongs on the right, and the right one on the left.",
            [vec![2, 0], leaf(0x80), leaf(0x00)].concat(),
        ),
        (
            "repeatedBit",
            "An inner node has the same bit as the node above it.",
            same_bit.concat(),
        ),
    ];
    inputs
        .into_iter()
        .map(|(name, description, proof)| {
            let error = tree::MalformedName::MalformedProof;
            let input = tree::MalformedInput { proof: Hex(proof) };
            case(name, description, input, tree::MalformedOutput { error })
        })
        .collect()
}

fn tree_vectors() -> tree::Vectors {
    tree::Vectors {
        description: "The tree of the central log, and proofs of its entries.".to_owned(),
        cases: tree::Cases {
            entries: entry_cases(),
            roots: root_cases(),
            proofs: proof_cases(),
            malformed: malformed_proof_cases(),
        },
    }
}

fn central_log() -> CentralLog<TestSuite> {
    let auditors = AUDITORS.map(|number| TestKey::new(number).to_verifying_key());
    let quorum = Quorum::new(auditors.to_vec(), 0).unwrap();
    CentralLog::new(LogId::from_bytes(LOG_ID), quorum)
}

/// Adds the entries, and publishes them in an epoch.
fn publish(
    log: &mut CentralLog<TestSuite>,
    entries: &[(EntryKey, EntryValue)],
    millis: i64,
) -> Epoch {
    for (key, value) in entries {
        log.insert(*key, *value).unwrap();
    }

    let epoch = log.propose(time(millis)).epoch;
    for number in &AUDITORS[..2] {
        log.add_signature(sign_epoch(&epoch, *number)).unwrap();
    }
    epoch
}

fn sign_epoch(epoch: &Epoch, auditor: u32) -> TestSignature {
    let hash = epoch.hash::<TestSuite>();
    TestKey::new(auditor).sign(Purpose::CentralLogEpoch, hash.as_bytes())
}

fn audit_cases() -> Vec<Case<epochs::AuditInput, AuditOutput>> {
    let auditor = AUDITORS[0];
    let mut log = central_log();
    let old_entries = [entry(0x00), entry(0x80)].map(|entry| entry.decode());
    publish(&mut log, &old_entries, EPOCH_TIME);
    publish(&mut log, &[entry(0xa0).decode()], EPOCH_TIME + HOUR);
    let [first, second] = log.proposals_from(0) else {
        panic!("Two epochs were published");
    };

    // Returns the second proposal with another epoch.
    let edited = |edit: fn(&mut Epoch)| {
        let mut proposal = second.clone();
        edit(&mut proposal.epoch);
        proposal
    };
    let mut replaced = second.clone();
    replaced.entries[0].0 = old_entries[1].0;

    let signs = |epoch: &Epoch| {
        AuditOutput::Signed(epochs::Signed {
            signature: Hex::new(sign_epoch(epoch, auditor).0),
            state: epoch.into(),
        })
    };
    let refuses = AuditOutput::Refused;

    let state = Some(&first.epoch);
    let now = EPOCH_TIME + HOUR;
    let cases = [
        (
            "firstEpoch",
            "The auditor checked no epoch before.",
            (None, vec![first.clone()], EPOCH_TIME),
            signs(&first.epoch),
        ),
        (
            "nextEpoch",
            "The epoch adds one entry.",
            (state, vec![second.clone()], now),
            signs(&second.epoch),
        ),
        (
            "missedEpoch",
            "The auditor checks both epochs, and signs the last one.",
            (None, vec![first.clone(), second.clone()], now),
            signs(&second.epoch),
        ),
        (
            "signedBefore",
            "The epoch is the last one the auditor checked.",
            (Some(&second.epoch), vec![second.clone()], now),
            signs(&second.epoch),
        ),
        (
            "largestClockSkew",
            "The epoch is 5 minutes in the future.",
            (state, vec![second.clone()], now - MAX_CLOCK_SKEW),
            signs(&second.epoch),
        ),
        (
            "otherCentralLog",
            "The epoch has another log id.",
            (
                state,
                vec![edited(|epoch| {
                    epoch.log_id = LogId::from_bytes(OTHER_LOG_ID)
                })],
                now,
            ),
            refuses(RefusalName::WrongLog),
        ),
        (
            "otherVersion",
            "The auditor checked another epoch with this number.",
            (
                Some(&second.epoch),
                vec![edited(|epoch| epoch.timestamp += 1)],
                now,
            ),
            refuses(RefusalName::Fork(1)),
        ),
        (
            "skippedEpoch",
            "Epoch 0 was not checked.",
            (None, vec![second.clone()], now),
            refuses(RefusalName::NotNext(1)),
        ),
        (
            "otherPreviousEpoch",
            "The epoch contains the hash of another epoch than the one before it.",
            (
                state,
                vec![edited(|epoch| epoch.previous = epoch.hash::<TestSuite>())],
                now,
            ),
            refuses(RefusalName::NotNext(1)),
        ),
        (
            "timeInFuture",
            "The epoch is 5 minutes and 1 millisecond in the future.",
            (state, vec![second.clone()], now - MAX_CLOCK_SKEW - 1),
            refuses(RefusalName::InvalidTime(1)),
        ),
        (
            "timeNotLater",
            "The epoch has the time of the epoch before it.",
            (
                state,
                vec![edited(|epoch| epoch.timestamp = EPOCH_TIME as u64)],
                now,
            ),
            refuses(RefusalName::InvalidTime(1)),
        ),
        (
            "otherRoot",
            "The root hash is not the one of the tree with the new entry.",
            (
                state,
                vec![edited(|epoch| epoch.root = RootHash::from_bytes([1; 32]))],
                now,
            ),
            refuses(RefusalName::InvalidTree(1)),
        ),
        (
            "replacedEntry",
            "The key of the new entry has an entry already.",
            (state, vec![replaced], now),
            refuses(RefusalName::InvalidTree(1)),
        ),
        (
            "olderEpoch",
            "The epoch is older than the last one the auditor checked.",
            (Some(&second.epoch), vec![first.clone()], now),
            refuses(RefusalName::Outdated),
        ),
        (
            "noProposals",
            "There is nothing to sign.",
            (state, vec![], now),
            refuses(RefusalName::Outdated),
        ),
    ];
    cases
        .into_iter()
        .map(|(name, description, (state, proposals, time), expected)| {
            let input = epochs::AuditInput {
                auditor: public_key(auditor),
                state: state.map(epochs::StateModel::from),
                proposals: proposals.iter().map(epochs::ProposalModel::from).collect(),
                time,
            };
            case(name, description, input, expected)
        })
        .collect()
}

fn quorum_cases() -> Vec<Case<epochs::QuorumInput, QuorumOutput>> {
    let auditors = |count: u32| public_keys((0..count).map(|position| AUDITORS[0] + position));
    let unsupported = TestKey::with_kind(AUDITORS[0], Kind::Unsupported);
    let threshold = QuorumOutput::Threshold;
    let error = QuorumOutput::Error;

    let cases = [
        (
            "oneAuditor",
            "One auditor, who is honest.",
            auditors(1),
            0,
            threshold(1),
        ),
        (
            "threeAuditors",
            "Three honest auditors.",
            auditors(3),
            0,
            threshold(2),
        ),
        (
            "oneOfThreeDishonest",
            "One of three auditors can be dishonest.",
            auditors(3),
            1,
            threshold(3),
        ),
        (
            "oneOfFourDishonest",
            "One of four auditors can be dishonest.",
            auditors(4),
            1,
            threshold(3),
        ),
        (
            "twoOfSevenDishonest",
            "Two of seven auditors can be dishonest.",
            auditors(7),
            2,
            threshold(5),
        ),
        (
            "tooFew",
            "Every auditor can be dishonest.",
            auditors(1),
            1,
            error(QuorumErrorName::TooFewAuditors),
        ),
        (
            "tooMany",
            "There are 65 auditors.",
            auditors(65),
            0,
            error(QuorumErrorName::TooManyAuditors),
        ),
        (
            "listedTwice",
            "Two auditors have the same key.",
            public_keys([AUDITORS[0], AUDITORS[1], AUDITORS[0]]),
            0,
            error(QuorumErrorName::DuplicateAuditor),
        ),
        (
            "unsupportedKey",
            "The key of the auditor is of kind 1, which cannot sign.",
            vec![Hex::new(unsupported.to_verifying_key().to_bytes())],
            0,
            error(QuorumErrorName::UnsupportedKey),
        ),
    ];
    cases
        .into_iter()
        .map(|(name, description, auditors, dishonest, expected)| {
            let input = epochs::QuorumInput {
                auditors,
                dishonest,
            };
            case(name, description, input, expected)
        })
        .collect()
}

/// An epoch, and one that follows it later.
fn two_epochs() -> [Epoch; 2] {
    let first = publish(&mut central_log(), &[entry(0x00).decode()], EPOCH_TIME);
    let later = Epoch {
        number: 70_000,
        previous: first.hash::<TestSuite>(),
        timestamp: first.timestamp + 1,
        ..first
    };
    [first, later]
}

fn encoding_cases() -> Vec<Case<epochs::EpochModel, epochs::EncodingOutput>> {
    let encoding = |name: &str, description: &str, epoch: Epoch| {
        let input = epochs::EpochModel {
            log_id: Hex::new(epoch.log_id.as_bytes()),
            number: epoch.number,
            previous_epoch_hash: Hex::new(epoch.previous.as_bytes()),
            root_hash: Hex::new(epoch.root.as_bytes()),
            timestamp: epoch.timestamp,
        };
        let expected = epochs::EncodingOutput {
            epoch: Hex::new(epoch.to_bytes()),
            hash: Hex::new(epoch.hash::<TestSuite>().as_bytes()),
        };
        case(name, description, input, expected)
    };
    let [first, later] = two_epochs();

    vec![
        encoding("first", "The first epoch has no epoch before it.", first),
        encoding("later", "An epoch with a larger number.", later),
    ]
}

fn malformed_epoch_cases() -> Vec<Case<epochs::MalformedInput, epochs::MalformedOutput>> {
    let bytes = two_epochs()[0].to_bytes();
    // The version follows the array header.
    let with_version = |version: &[u8]| [&bytes[..1], version, &bytes[2..]].concat();

    let inputs = [
        ("otherVersion", "The version is 2.", with_version(&[2])),
        (
            "longInteger",
            "The version is encoded in more bytes than needed.",
            with_version(&[0x18, 1]),
        ),
        (
            "trailingByte",
            "A byte follows the epoch.",
            [&bytes[..], &[0]].concat(),
        ),
        (
            "truncated",
            "The last byte is missing.",
            bytes[..bytes.len() - 1].to_vec(),
        ),
    ];
    inputs
        .into_iter()
        .map(|(name, description, epoch)| {
            let error = epochs::MalformedName::MalformedEpoch;
            let input = epochs::MalformedInput { epoch: Hex(epoch) };
            case(name, description, input, epochs::MalformedOutput { error })
        })
        .collect()
}

fn signature_cases() -> Vec<Case<epochs::SignaturesInput, epochs::SignaturesOutput>> {
    let [epoch, other_epoch] = two_epochs();
    let [a, b, c] = AUDITORS;
    let by = |auditor| sign_epoch(&epoch, auditor);
    let renamed = TestKey::new(a)
        .with_id(KeyId::from_bytes(RENAMED_KEY_ID))
        .sign(
            Purpose::CentralLogEpoch,
            epoch.hash::<TestSuite>().as_bytes(),
        );
    let as_link = TestKey::new(b).sign(Purpose::TrustLogLink, epoch.hash::<TestSuite>().as_bytes());

    let inputs = [
        (
            "met",
            "Two of three auditors signed.",
            vec![by(a), by(c)],
            true,
        ),
        (
            "tooFew",
            "One of three auditors signed.",
            vec![by(a)],
            false,
        ),
        (
            "sameAuditor",
            "One auditor signed twice.",
            vec![by(a), by(a)],
            false,
        ),
        (
            "sameAuditorRenamed",
            "One auditor signed twice, the second time with another key id. Both signatures are valid.",
            vec![by(a), renamed],
            false,
        ),
        (
            "otherSigner",
            "One signature is made by a key that is not an auditor.",
            vec![by(a), by(OTHER_KEY)],
            false,
        ),
        (
            "ignoredSignature",
            "Two auditors and another key signed.",
            vec![by(OTHER_KEY), by(a), by(b)],
            true,
        ),
        (
            "otherPurpose",
            "One signature is made for links.",
            vec![by(a), as_link],
            false,
        ),
        (
            "otherEpoch",
            "One signature is made for another epoch.",
            vec![by(a), sign_epoch(&other_epoch, b)],
            false,
        ),
        (
            "lastCountedSignature",
            "The signature of the second auditor is the 64th.",
            [vec![by(a); 63], vec![by(b)]].concat(),
            true,
        ),
        (
            "tooManySignatures",
            "The signature of the second auditor is the 65th.",
            [vec![by(a); 64], vec![by(b)]].concat(),
            false,
        ),
    ];
    inputs
        .into_iter()
        .map(|(name, description, signatures, is_met)| {
            let input = epochs::SignaturesInput {
                auditors: public_keys(AUDITORS),
                dishonest: 0,
                epoch: Hex::new(epoch.to_bytes()),
                signatures: signatures
                    .iter()
                    .map(|signature| Hex::new(signature.0))
                    .collect(),
            };
            case(
                name,
                description,
                input,
                epochs::SignaturesOutput { is_met },
            )
        })
        .collect()
}

fn epochs_vectors() -> epochs::Vectors {
    epochs::Vectors {
        description: "Epochs of the central log, and the auditors that sign them.".to_owned(),
        log_id: Hex::new(LOG_ID),
        cases: epochs::Cases {
            encodings: encoding_cases(),
            malformed: malformed_epoch_cases(),
            audits: audit_cases(),
            quorums: quorum_cases(),
            signatures: signature_cases(),
        },
    }
}

/// Returns the entries of links, the first of which has the sequence number `start`.
fn link_entries(actor: Actor, links: &[Link], start: u64) -> Vec<(EntryKey, EntryValue)> {
    (start..)
        .zip(links)
        .map(|(sequence, link)| {
            let hash = LinkHash::from_bytes(link_hash(&link.outer));
            let key = entry_key::<TestSuite>(actor.id(), sequence);
            (key, entry_value(hash))
        })
        .collect()
}

/// Proves the entries of the actor in this range of sequence numbers.
fn prove(log: &CentralLog<TestSuite>, sequences: RangeInclusive<u64>) -> client::ProofModel {
    let keys: Vec<EntryKey> = sequences
        .map(|sequence| entry_key::<TestSuite>(ACTOR.id(), sequence))
        .collect();
    let proof: EpochProof<TestSuite> = log.prove(&keys).unwrap();
    client::ProofModel::from(&proof)
}

fn client_state(epoch: Option<&Epoch>, proven: u64, waiting: &[i64]) -> client::StateModel {
    client::StateModel {
        log_id: Hex::new(LOG_ID),
        epoch: epoch.map(|epoch| client::SeenModel {
            number: epoch.number,
            hash: Hex::new(epoch.hash::<TestSuite>().as_bytes()),
        }),
        proven,
        waiting: waiting.to_vec(),
    }
}

fn pull(
    (name, description): (&str, &str),
    (time, before): (i64, Option<client::StateModel>),
    links: &[Link],
    proof: Option<&client::ProofModel>,
    (result, state): (PullResult, client::StateModel),
) -> Case<client::PullInput, client::PullOutput> {
    let input = client::PullInput {
        time,
        state: before,
        links: links.to_vec(),
        proof: proof.cloned(),
    };
    case(
        name,
        description,
        input,
        client::PullOutput { result, state },
    )
}

/// Three links of the actor. Epoch 0 has the entries of links 0 and 1, and epoch 1 also has that of
/// link 2.
struct World {
    links: Vec<Link>,
    first: Epoch,
    second: Epoch,
    /// Proves in epoch 0 that there are two links.
    first_proof: client::ProofModel,
    first_log: CentralLog<TestSuite>,
    second_log: CentralLog<TestSuite>,
    /// Has no entries of the actor.
    other_log: CentralLog<TestSuite>,
}

impl World {
    fn new() -> Self {
        let messages = [
            genesis(),
            append(FIRST_KEY, application(SET_FLAG, "a")),
            append(FIRST_KEY, application(SET_FLAG, "b")),
        ];
        let links = write(&messages);
        let other_links = links::write(OTHER_ACTOR, &REGISTRY, &messages).links;
        let other_entries = link_entries(OTHER_ACTOR, &other_links, 0);

        let mut first_log = central_log();
        let entries = [other_entries.clone(), link_entries(ACTOR, &links[..2], 0)].concat();
        let first = publish(&mut first_log, &entries, EPOCH_TIME);
        let mut second_log = first_log.clone();
        let entries = link_entries(ACTOR, &links[2..], 2);
        let second = publish(&mut second_log, &entries, EPOCH_TIME + HOUR);
        let mut other_log = central_log();
        publish(&mut other_log, &other_entries, EPOCH_TIME);

        Self {
            links,
            first,
            second,
            first_proof: prove(&first_log, 0..=2),
            first_log,
            second_log,
            other_log,
        }
    }
}

fn proven_cases(world: &World) -> Vec<Case<client::PullInput, client::PullOutput>> {
    let first = Some(&world.first);
    let proof = Some(&world.first_proof);
    let other_epoch = world.other_log.published().unwrap().epoch;
    let other_state = client::StateModel {
        log_id: Hex::new(OTHER_LOG_ID),
        ..client_state(Some(&world.second), 3, &[])
    };

    let now = EPOCH_TIME + MINUTE;
    let long_ago = EPOCH_TIME - MAX_DELAY;
    let two_proven = PullResult::Proven {
        links: 2,
        time: EPOCH_TIME,
    };

    vec![
        pull(
            (
                "proven",
                "Every link has an entry, and there are no other entries.",
            ),
            (now, None),
            &world.links[..2],
            proof,
            (two_proven, client_state(first, 2, &[])),
        ),
        pull(
            ("laterLink", "Link 2 is newer than the epoch."),
            (now, None),
            &world.links,
            proof,
            (two_proven, client_state(first, 2, &[now])),
        ),
        pull(
            (
                "laterLinkIsProven",
                "The next epoch has the entry of the link that was waiting. The proof starts at \
                 link 2.",
            ),
            (now + HOUR, Some(client_state(first, 2, &[LINK_TIME]))),
            &world.links,
            Some(&prove(&world.second_log, 2..=3)),
            (
                PullResult::Proven {
                    links: 3,
                    time: EPOCH_TIME + HOUR,
                },
                client_state(Some(&world.second), 3, &[]),
            ),
        ),
        pull(
            ("noLog", "The actor has no log, and no entries."),
            (now, None),
            &[],
            Some(&prove(&world.other_log, 0..=0)),
            (
                PullResult::Proven {
                    links: 0,
                    time: EPOCH_TIME,
                },
                client_state(Some(&other_epoch), 0, &[]),
            ),
        ),
        pull(
            ("longestAge", "The age of the epoch is maxAge."),
            (EPOCH_TIME + MAX_AGE, None),
            &world.links[..2],
            proof,
            (two_proven, client_state(first, 2, &[])),
        ),
        pull(
            (
                "longestDelay",
                "Link 2 was first seen maxDelay before the epoch.",
            ),
            (now, Some(client_state(None, 0, &[long_ago; 3]))),
            &world.links,
            proof,
            (two_proven, client_state(first, 2, &[long_ago])),
        ),
        pull(
            (
                "clockWasAhead",
                "Link 2 was first seen at a time that is in the future. It is set to the current \
                 time.",
            ),
            (now, Some(client_state(first, 2, &[now + HOUR]))),
            &world.links,
            proof,
            (two_proven, client_state(first, 2, &[now])),
        ),
        pull(
            (
                "stateOfOtherCentralLog",
                "The state belongs to another central log, and is not used.",
            ),
            (now, Some(other_state)),
            &world.links[..2],
            proof,
            (two_proven, client_state(first, 2, &[])),
        ),
    ]
}

fn unproven_cases(world: &World) -> Vec<Case<client::PullInput, client::PullOutput>> {
    let links = &world.links[..2];
    let first = Some(&world.first);
    let second = Some(&world.second);
    let proof = &world.first_proof;

    let one_signature = client::ProofModel {
        signatures: proof.signatures[..1].to_vec(),
        ..proof.clone()
    };
    let other_tree = client::ProofModel {
        tree: prove(&world.other_log, 0..=2).tree,
        ..proof.clone()
    };
    let other_epoch = Epoch {
        log_id: LogId::from_bytes(OTHER_LOG_ID),
        ..world.first
    };
    let other_central_log = client::ProofModel {
        epoch: Hex::new(other_epoch.to_bytes()),
        signatures: AUDITORS[..2]
            .iter()
            .map(|number| Hex::new(sign_epoch(&other_epoch, *number).0))
            .collect(),
        tree: proof.tree.clone(),
    };

    let now = EPOCH_TIME + MINUTE;
    let too_long_ago = EPOCH_TIME - MAX_DELAY - 1;
    let missing = PullResult::Unproven(UnprovenName::Missing);
    let invalid = PullResult::Unproven(UnprovenName::Invalid);
    let outdated = PullResult::Unproven(UnprovenName::Outdated);
    let overdue = PullResult::Unproven(UnprovenName::Overdue(2));

    vec![
        pull(
            ("noProof", "The server gives no proof."),
            (now, None),
            links,
            None,
            (missing, client_state(None, 0, &[now; 2])),
        ),
        pull(
            ("tooFewSignatures", "One auditor signed the epoch."),
            (now, None),
            links,
            Some(&one_signature),
            (invalid, client_state(None, 0, &[now; 2])),
        ),
        pull(
            (
                "otherTree",
                "The root hash of the tree is not that of the epoch.",
            ),
            (now, None),
            links,
            Some(&other_tree),
            (invalid, client_state(None, 0, &[now; 2])),
        ),
        pull(
            (
                "otherCentralLog",
                "The epoch belongs to another central log.",
            ),
            (now, None),
            links,
            Some(&other_central_log),
            (invalid, client_state(None, 0, &[now; 2])),
        ),
        pull(
            (
                "endNotCovered",
                "The proof leaves out whether there is a link 2. The epoch is stored.",
            ),
            (now, None),
            links,
            Some(&prove(&world.first_log, 0..=1)),
            (invalid, client_state(first, 0, &[now; 2])),
        ),
        pull(
            ("oldEpoch", "The epoch is older than maxAge."),
            (EPOCH_TIME + MAX_AGE + 1, None),
            links,
            Some(proof),
            (outdated, client_state(first, 2, &[])),
        ),
        pull(
            (
                "epochInFuture",
                "The epoch is more than maxAge after the local time.",
            ),
            (EPOCH_TIME - MAX_AGE - 1, None),
            links,
            Some(proof),
            (outdated, client_state(first, 2, &[])),
        ),
        pull(
            (
                "olderThanBefore",
                "The client saw epoch 1 with this log before.",
            ),
            (now, Some(client_state(second, 0, &[LINK_TIME; 2]))),
            links,
            Some(proof),
            (outdated, client_state(second, 2, &[])),
        ),
        pull(
            (
                "overdueLink",
                "Link 2 was first seen more than maxDelay before the epoch, which has no entry \
                 for it.",
            ),
            (now, Some(client_state(None, 2, &[too_long_ago]))),
            &world.links,
            Some(proof),
            (overdue, client_state(first, 2, &[too_long_ago])),
        ),
    ]
}

fn refused_cases(world: &World) -> Vec<Case<client::PullInput, client::PullOutput>> {
    let first = Some(&world.first);
    let proof = Some(&world.first_proof);
    let other_link = write(&[genesis(), append(FIRST_KEY, application(SET_FLAG, "c"))]);
    let other_version = client::StateModel {
        epoch: Some(client::SeenModel {
            number: world.first.number,
            hash: Hex(vec![1; 32]),
        }),
        ..client_state(None, 1, &[LINK_TIME])
    };

    let now = EPOCH_TIME + MINUTE;
    let refused = PullResult::Refused;

    vec![
        pull(
            ("hiddenLink", "Link 1 has an entry, but is not served."),
            (now, None),
            &world.links[..1],
            proof,
            (
                refused(ContradictionName::HiddenLink(1)),
                client_state(first, 0, &[]),
            ),
        ),
        pull(
            ("hiddenLog", "No link is served, but link 0 has an entry."),
            (now, None),
            &[],
            proof,
            (
                refused(ContradictionName::HiddenLink(0)),
                client_state(first, 0, &[]),
            ),
        ),
        pull(
            (
                "otherLink",
                "The entry of link 1 is that of another link. Only the epoch is added to the \
                 state.",
            ),
            (now, Some(client_state(None, 0, &[LINK_TIME]))),
            &other_link,
            proof,
            (
                refused(ContradictionName::ForkedLink(1)),
                client_state(first, 0, &[LINK_TIME]),
            ),
        ),
        pull(
            (
                "otherVersionOfEpoch",
                "The client saw another epoch with this number.",
            ),
            (now, Some(other_version.clone())),
            &world.links[..2],
            proof,
            (refused(ContradictionName::ForkedEpoch(0)), other_version),
        ),
    ]
}

fn client_vectors() -> client::Vectors {
    let world = World::new();

    client::Vectors {
        description: "Comparing a trust log with the central log.".to_owned(),
        actor: ACTOR,
        registry: REGISTRY.to_vec(),
        keys: public_keys([FIRST_KEY]),
        policy: client::Policy {
            log_id: Hex::new(LOG_ID),
            auditors: public_keys(AUDITORS),
            dishonest: 0,
            max_age: MAX_AGE,
            max_delay: MAX_DELAY,
        },
        cases: client::Cases {
            pulls: [
                proven_cases(&world),
                unproven_cases(&world),
                refused_cases(&world),
            ]
            .into_iter()
            .flatten()
            .collect(),
        },
    }
}

fn format(vectors: &impl Serialize) -> String {
    let json = serde_json::to_string_pretty(vectors).unwrap();
    format!("{json}\n")
}

/// Returns the name, the stored and the generated content of each file.
fn files() -> [(&'static str, &'static str, String); 4] {
    [
        (
            "links.json",
            include_str!("../../../../test-vectors/trust-log/links.json"),
            format(&links_vectors()),
        ),
        (
            "tree.json",
            include_str!("../../../../test-vectors/trust-log/tree.json"),
            format(&tree_vectors()),
        ),
        (
            "epochs.json",
            include_str!("../../../../test-vectors/trust-log/epochs.json"),
            format(&epochs_vectors()),
        ),
        (
            "client.json",
            include_str!("../../../../test-vectors/trust-log/client.json"),
            format(&client_vectors()),
        ),
    ]
}

#[test]
fn files_are_reproduced() {
    for (name, stored, generated) in files() {
        // Git can check out the files with CRLF on Windows.
        let stored = stored.replace("\r\n", "\n");
        assert!(stored == generated, "{name} differs");
    }
}

#[test]
#[ignore = "Writes the test vectors"]
fn write_files() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/trust-log");

    for (name, _, generated) in files() {
        std::fs::write(directory.join(name), generated).unwrap();
    }
}
