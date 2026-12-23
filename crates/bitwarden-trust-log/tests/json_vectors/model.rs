//! The JSON structures that several files share.

use bitwarden_trust_log::protocol::{
    KeyId, Signer, Suite, Thumbprint,
    central::{EntryKey, EntryValue, QuorumError},
    log::{
        ActorId, ActorKind, EncodedLink, KeyScope, KeyType, MessageType, Registry,
        RevocationReason, VerifyErrorReason, Visibility,
    },
    sync::{CentralLogError, UnprovenReason},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::suite::{TestKey, TestSignature, TestSuite, TestVerifyingKey};

/// Bytes as lowercase hex.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Hex(pub Vec<u8>);

impl TryFrom<String> for Hex {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let bytes = hex::decode(&text).map_err(|error| error.to_string())?;
        if hex::encode(&bytes) != text {
            return Err(format!("{text} is not lowercase"));
        }
        Ok(Self(bytes))
    }
}

impl From<Hex> for String {
    fn from(bytes: Hex) -> Self {
        hex::encode(bytes.0)
    }
}

impl Hex {
    pub fn new(bytes: impl AsRef<[u8]>) -> Self {
        Self(bytes.as_ref().to_vec())
    }

    pub fn array<const N: usize>(&self) -> [u8; N] {
        self.0.as_slice().try_into().unwrap()
    }
}

/// Defines the JSON form of an enum of the crate. A variant that is added to the crate does not
/// compile until it is added here.
macro_rules! mirror {
    ($name:ident of $of:ident { $($variant:ident $(($field:ident: $type:ty))?),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub enum $name {
            $($variant $(($type))?,)+
        }

        impl From<$of> for $name {
            fn from(value: $of) -> Self {
                match value {
                    $($of::$variant $(($field))? => Self::$variant $(($field))?,)+
                }
            }
        }

        impl From<$name> for $of {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant $(($field))? => Self::$variant $(($field))?,)+
                }
            }
        }

        #[allow(dead_code)]
        impl $name {
            pub const NAMES: &[&'static str] = &[$(stringify!($variant)),+];

            pub fn variant(self) -> &'static str {
                match self {
                    $(Self::$variant { .. } => stringify!($variant),)+
                }
            }
        }
    };
}

mirror!(ActorKindName of ActorKind { User, Organization, Provider });
mirror!(VisibilityName of Visibility { Public, Privileged, Private });
mirror!(KeyTypeName of KeyType { PublicKeyEncryption, Signature });
mirror!(KeyScopeName of KeyScope { Default, InviteLink });
mirror!(RevocationName of RevocationReason { Rotation, Compromise });
mirror!(VerifyReasonName of VerifyErrorReason {
    Empty,
    InvalidEncoding,
    UnsupportedVersion,
    SequenceGap,
    BrokenChain,
    UnknownType,
    VisibilityMismatch,
    MissingSignature,
    InvalidSignature,
    SignerNotValid,
    UnknownKey,
    InnerMismatch,
    MissingInner,
    InvalidBody,
    SelfRevocation,
    WrongActor,
    PinMismatch,
    NotAnchored,
});
mirror!(QuorumErrorName of QuorumError {
    TooFewAuditors,
    TooManyAuditors,
    DuplicateAuditor,
    UnsupportedKey,
});
mirror!(UnprovenName of UnprovenReason {
    Missing,
    Invalid,
    Outdated,
    Overdue(sequence: u64),
});
mirror!(ContradictionName of CentralLogError {
    HiddenLink(sequence: u64),
    ForkedLink(sequence: u64),
    ForkedEpoch(number: u64),
});

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Case<I, E> {
    pub name: String,
    pub description: String,
    pub input: I,
    pub expected: E,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Actor {
    pub kind: ActorKindName,
    pub id: Uuid,
}

impl Actor {
    pub fn id(self) -> ActorId {
        ActorId {
            kind: self.kind.into(),
            id: self.id,
        }
    }
}

/// An application message type.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisteredType {
    pub message_type: u16,
    pub visibility: VisibilityName,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Link {
    pub outer: Hex,
    pub signature: Option<Hex>,
    pub inner: Option<Hex>,
}

impl From<&EncodedLink<TestSuite>> for Link {
    fn from(link: &EncodedLink<TestSuite>) -> Self {
        Self {
            outer: Hex::new(&link.outer),
            signature: link.signature.map(|signature| Hex::new(signature.0)),
            inner: link.inner.as_ref().map(Hex::new),
        }
    }
}

impl Link {
    pub fn decode(&self) -> EncodedLink<TestSuite> {
        EncodedLink {
            outer: self.outer.0.clone(),
            signature: self.signature.as_ref().map(signature),
            inner: self.inner.as_ref().map(|inner| inner.0.clone()),
        }
    }
}

/// An entry of the central log.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    pub key: Hex,
    pub value: Hex,
}

impl From<&(EntryKey, EntryValue)> for Entry {
    fn from((key, value): &(EntryKey, EntryValue)) -> Self {
        Self {
            key: Hex::new(key.as_bytes()),
            value: Hex::new(value.as_bytes()),
        }
    }
}

impl Entry {
    pub fn decode(&self) -> (EntryKey, EntryValue) {
        (
            entry_key(&self.key),
            EntryValue::from_bytes(self.value.array()),
        )
    }
}

pub fn parse<T: DeserializeOwned>(json: &str) -> T {
    serde_json::from_str(json).unwrap()
}

pub fn registry(types: &[RegisteredType]) -> Registry {
    types.iter().fold(Registry::new(), |registry, registered| {
        registry
            .register(
                MessageType(registered.message_type),
                registered.visibility.into(),
            )
            .unwrap()
    })
}

pub fn time(millis: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(millis).unwrap()
}

pub fn entry_key(bytes: &Hex) -> EntryKey {
    EntryKey::from_bytes(bytes.array())
}

pub fn key_id(bytes: &Hex) -> KeyId {
    KeyId::from_bytes(bytes.array())
}

pub fn thumbprint(bytes: &Hex) -> Thumbprint {
    Thumbprint::from_bytes(bytes.array())
}

pub fn signature(bytes: &Hex) -> TestSignature {
    TestSignature(bytes.array())
}

pub fn verifying_key(bytes: &Hex) -> TestVerifyingKey {
    TestSuite::decode_key(&bytes.0).unwrap()
}

pub fn verifying_keys(keys: &[Hex]) -> Vec<TestVerifyingKey> {
    keys.iter().map(verifying_key).collect()
}

/// Returns the signing key of a public key. Its id has to be the one derived from its number.
pub fn signing_key(bytes: &Hex) -> TestKey {
    let (_, number) = bytes.0.split_last_chunk().unwrap();
    let key = TestKey::new(u32::from_be_bytes(*number));

    assert_eq!(key.verifying_key().unwrap(), verifying_key(bytes));
    key
}
