//! `links.json`: writing and verifying trust logs.

use std::collections::BTreeSet;

use bitwarden_trust_log::protocol::{
    KeyAlgorithm,
    log::{
        AddKeyBody, Anchor, KeyState, LinkHash, Message, MessageType, Pin, Replay, RevokeKeyBody,
        TrustLog, Verifier, VerifyError,
    },
};
use serde::{Deserialize, Serialize};

use crate::{
    model::{
        Actor, Case, Hex, KeyScopeName, KeyTypeName, Link, RegisteredType, RevocationName,
        VerifyReasonName, VisibilityName, key_id, parse, registry, signing_key, thumbprint, time,
        verifying_keys,
    },
    suite::TestSuite,
};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Vectors {
    pub description: String,
    pub actor: Actor,
    pub registry: Vec<RegisteredType>,
    pub cases: Cases,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cases {
    pub appends: Vec<Case<AppendInput, AppendOutput>>,
    pub reads: Vec<Case<ReadInput, State>>,
    pub invalid: Vec<Case<ReadInput, Failure>>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppendInput {
    pub messages: Vec<Append>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Append {
    pub signer: Hex,
    pub time: i64,
    pub message: MessageModel,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppendOutput {
    pub links: Vec<Link>,
    pub head_hash: Hex,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadInput {
    pub keys: Vec<Hex>,
    pub links: Vec<Link>,
    pub replay: ReplayModel,
    pub entitlement: VisibilityName,
    pub pin: Option<PinModel>,
    pub anchor: AnchorModel,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum AnchorModel {
    FirstContact,
    /// The thumbprints of the accepted keys.
    SignedBy(Vec<Hex>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ReplayModel {
    Full,
    Sparse { types: BTreeSet<u16> },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PinModel {
    pub actor: Actor,
    pub sequence: u64,
    pub hash: Hex,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct State {
    pub head_sequence: u64,
    pub head_hash: Hex,
    pub keys: Vec<KeyModel>,
    pub messages: Vec<Replayed>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Replayed {
    pub sequence: u64,
    pub message: MessageModel,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyModel {
    pub key_id: Hex,
    pub thumbprint: Hex,
    pub key_type: KeyTypeName,
    pub algorithm: u8,
    pub scope: KeyScopeName,
    pub added_at_sequence: u64,
    pub revoked: Option<Revoked>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Revoked {
    pub sequence: u64,
    pub reason: RevocationName,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum MessageModel {
    AddKey {
        key_id: Hex,
        thumbprint: Hex,
        key_type: KeyTypeName,
        algorithm: u8,
        scope: KeyScopeName,
    },
    RevokeKey {
        key_id: Hex,
        reason: RevocationName,
    },
    Application {
        message_type: u16,
        body: Hex,
    },
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Failure {
    pub sequence: u64,
    pub reason: VerifyReasonName,
}

impl From<&Message> for MessageModel {
    fn from(message: &Message) -> Self {
        match message {
            Message::AddKey(add) => Self::AddKey {
                key_id: Hex::new(add.key_id.as_bytes()),
                thumbprint: Hex::new(add.thumbprint.as_bytes()),
                key_type: add.key_type.into(),
                algorithm: add.algorithm.0,
                scope: add.scope.into(),
            },
            Message::RevokeKey(revoke) => Self::RevokeKey {
                key_id: Hex::new(revoke.key_id.as_bytes()),
                reason: revoke.reason.into(),
            },
            Message::Application { message_type, body } => Self::Application {
                message_type: message_type.0,
                body: Hex::new(body),
            },
        }
    }
}

impl MessageModel {
    fn decode(&self) -> Message {
        match self {
            Self::AddKey {
                key_id: id,
                thumbprint: print,
                key_type,
                algorithm,
                scope,
            } => Message::AddKey(AddKeyBody {
                key_id: key_id(id),
                thumbprint: thumbprint(print),
                key_type: (*key_type).into(),
                algorithm: KeyAlgorithm(*algorithm),
                scope: (*scope).into(),
            }),
            Self::RevokeKey { key_id: id, reason } => Message::RevokeKey(RevokeKeyBody {
                key_id: key_id(id),
                reason: (*reason).into(),
            }),
            Self::Application { message_type, body } => Message::Application {
                message_type: MessageType(*message_type),
                body: body.0.clone(),
            },
        }
    }
}

impl From<&KeyState> for KeyModel {
    fn from(key: &KeyState) -> Self {
        Self {
            key_id: Hex::new(key.key_id.as_bytes()),
            thumbprint: Hex::new(key.thumbprint.as_bytes()),
            key_type: key.key_type.into(),
            algorithm: key.algorithm.0,
            scope: key.scope.into(),
            added_at_sequence: key.added_at_sequence,
            revoked: key.revoked.map(|(sequence, reason)| Revoked {
                sequence,
                reason: reason.into(),
            }),
        }
    }
}

impl From<&TrustLog<TestSuite>> for State {
    fn from(log: &TrustLog<TestSuite>) -> Self {
        Self {
            head_sequence: log.head().sequence,
            head_hash: Hex::new(log.head().hash.as_bytes()),
            keys: log.keys().iter().map(KeyModel::from).collect(),
            messages: log
                .messages()
                .iter()
                .map(|(sequence, message)| Replayed {
                    sequence: *sequence,
                    message: message.into(),
                })
                .collect(),
        }
    }
}

pub fn vectors() -> Vectors {
    parse(include_str!(
        "../../../../test-vectors/trust-log/links.json"
    ))
}

/// Writes a log. The first message adds the key of its signer.
pub fn write(actor: Actor, types: &[RegisteredType], messages: &[Append]) -> AppendOutput {
    let registry = registry(types);
    let (first, rest) = messages.split_first().unwrap();

    let signer = signing_key(&first.signer);
    let (mut log, genesis) = TrustLog::create(actor.id(), &signer, time(first.time)).unwrap();
    assert_eq!(log.messages()[0].1, first.message.decode());

    let mut links = vec![Link::from(&genesis)];
    for append in rest {
        let signer = signing_key(&append.signer);
        let message = append.message.decode();
        let link = log
            .append(message, &signer, time(append.time), &registry)
            .unwrap();
        links.push(Link::from(&link));
    }

    AppendOutput {
        links,
        head_hash: Hex::new(log.head().hash.as_bytes()),
    }
}

pub fn read(
    actor: Actor,
    types: &[RegisteredType],
    input: &ReadInput,
) -> Result<TrustLog<TestSuite>, VerifyError> {
    let links: Vec<_> = input.links.iter().map(Link::decode).collect();
    let replay = match &input.replay {
        ReplayModel::Full => Replay::Full,
        ReplayModel::Sparse { types } => Replay::Sparse {
            types: types.iter().copied().map(MessageType).collect(),
        },
    };

    Verifier::<TestSuite> {
        actor: actor.id(),
        registry: &registry(types),
        keys: &verifying_keys(&input.keys),
        entitlement: input.entitlement.into(),
        pin: input.pin.as_ref().map(|pin| Pin {
            actor: pin.actor.id(),
            sequence: pin.sequence,
            hash: LinkHash::from_bytes(pin.hash.array()),
        }),
        anchor: match &input.anchor {
            AnchorModel::FirstContact => Anchor::FirstContact,
            AnchorModel::SignedBy(keys) => Anchor::SignedBy(keys.iter().map(thumbprint).collect()),
        },
    }
    .verify(&links, replay)
}

#[test]
fn appends() {
    let vectors = vectors();

    for case in &vectors.cases.appends {
        let written = write(vectors.actor, &vectors.registry, &case.input.messages);
        assert_eq!(written, case.expected, "{}", case.name);
    }
}

#[test]
fn reads() {
    let vectors = vectors();

    for case in &vectors.cases.reads {
        let state = read(vectors.actor, &vectors.registry, &case.input)
            .as_ref()
            .map(State::from)
            .map_err(ToString::to_string);
        assert_eq!(state.as_ref(), Ok(&case.expected), "{}", case.name);
    }
}

#[test]
fn invalid() {
    let vectors = vectors();

    for case in &vectors.cases.invalid {
        let failure = read(vectors.actor, &vectors.registry, &case.input)
            .map(|log| State::from(&log))
            .map_err(|error| Failure {
                sequence: error.sequence,
                reason: error.reason.into(),
            });
        assert_eq!(failure.as_ref(), Err(&case.expected), "{}", case.name);
    }
}
