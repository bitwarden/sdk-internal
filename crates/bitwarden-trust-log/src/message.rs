use bitwarden_crypto::{
    CoseKeyThumbprint, CoseKeyThumbprintExt, CoseSerializable, KeyId, PublicKey,
    SignatureAlgorithm, VerifyingKey,
};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::{
    ActorId, AppendError, EncodedLink, KeyAlgorithm, KeyScope, KeyType, RevocationReason,
    encoding::{HASH_SIZE, HashDomain, decode, encode, hash},
};

/// The label of the key id in a COSE_Key.
/// Ref: <https://www.rfc-editor.org/rfc/rfc9052#section-7.1>
const COSE_KEY_ID_LABEL: i64 = 2;

const KEY_ID_SIZE: usize = 16;

/// Identifies the kind of action a link records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MessageType(pub u16);

impl MessageType {
    /// The actor added a key it controls.
    pub const ADD_KEY: Self = Self(0);
    /// The actor revoked one of its keys.
    pub const REVOKE_KEY: Self = Self(1);

    pub(crate) fn is_key_event(self) -> bool {
        self == Self::ADD_KEY || self == Self::REVOKE_KEY
    }
}

/// The body of an `add_key` message.
#[derive(Clone, Debug, PartialEq)]
pub struct AddKeyBody {
    /// The id of the key.
    pub key_id: KeyId,
    /// The thumbprint of the public key.
    pub thumbprint: CoseKeyThumbprint,
    /// What the key is used for.
    pub key_type: KeyType,
    /// The algorithm of the key.
    pub algorithm: KeyAlgorithm,
    /// Where the key may be used.
    pub scope: KeyScope,
}

impl AddKeyBody {
    /// Describes a signature key.
    pub fn signature_key(key: &VerifyingKey, scope: KeyScope) -> Result<Self, AppendError> {
        if key.algorithm() != SignatureAlgorithm::MlDsa44 {
            return Err(AppendError::UnsupportedKey);
        }

        Ok(Self {
            key_id: verifying_key_id(key).ok_or(AppendError::UnsupportedKey)?,
            thumbprint: key.thumbprint()?,
            key_type: KeyType::Signature,
            algorithm: KeyAlgorithm::MlDsa,
            scope,
        })
    }

    /// Describes a public encryption key.
    pub fn encryption_key(
        key_id: KeyId,
        key: &PublicKey,
        scope: KeyScope,
    ) -> Result<Self, AppendError> {
        Ok(Self {
            key_id,
            thumbprint: key.thumbprint()?,
            key_type: KeyType::PublicKeyEncryption,
            algorithm: KeyAlgorithm::Rsa,
            scope,
        })
    }
}

/// Reads the key id from the COSE encoding of a verifying key.
fn verifying_key_id(key: &VerifyingKey) -> Option<KeyId> {
    let cose_key: Value = ciborium::from_reader(key.to_cose().as_ref()).ok()?;
    let label = Value::from(COSE_KEY_ID_LABEL);

    let (_, key_id) = cose_key.as_map()?.iter().find(|(key, _)| *key == label)?;
    KeyId::try_from(key_id.as_bytes()?.as_slice()).ok()
}

/// The body of a `revoke_key` message.
#[derive(Clone, Debug, PartialEq)]
pub struct RevokeKeyBody {
    /// The id of the revoked key.
    pub key_id: KeyId,
    /// Why the key was revoked.
    pub reason: RevocationReason,
}

/// An action recorded on a trust log.
#[derive(Clone, PartialEq)]
pub enum Message {
    /// The actor added a key it controls.
    AddKey(AddKeyBody),
    /// The actor revoked one of its keys.
    RevokeKey(RevokeKeyBody),
    /// An action defined by the application.
    Application {
        /// The registered type of the action.
        message_type: MessageType,
        /// The content of the action, encoded by the application.
        body: Vec<u8>,
    },
}

/// Shows the length of an application body, which can be private, instead of its content.
impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Message::AddKey(add) => f
                .debug_struct("AddKey")
                .field("key_id", &add.key_id)
                .field("thumbprint", &add.thumbprint)
                .field("key_type", &add.key_type)
                .field("algorithm", &add.algorithm)
                .field("scope", &add.scope)
                .finish(),
            Message::RevokeKey(revoke) => f
                .debug_struct("RevokeKey")
                .field("key_id", &revoke.key_id)
                .field("reason", &revoke.reason)
                .finish(),
            Message::Application { message_type, body } => f
                .debug_struct("Application")
                .field("message_type", message_type)
                .field("body_length", &body.len())
                .finish(),
        }
    }
}

impl Message {
    /// Returns the type of the message.
    pub fn message_type(&self) -> MessageType {
        match self {
            Message::AddKey(_) => MessageType::ADD_KEY,
            Message::RevokeKey(_) => MessageType::REVOKE_KEY,
            Message::Application { message_type, .. } => *message_type,
        }
    }

    /// Returns the message of a link signed by this device.
    pub(crate) fn of(link: &EncodedLink) -> Option<Self> {
        let inner: InnerMessage = decode(link.inner.as_ref()?)?;
        let body = Body::decode(inner.message_type, inner.body)?;
        Some(body.message)
    }
}

/// Key id, thumbprint, type, algorithm, scope, and the log's actor on the genesis link.
type AddKeyWire = (
    ByteArray<KEY_ID_SIZE>,
    ByteArray<HASH_SIZE>,
    KeyType,
    KeyAlgorithm,
    KeyScope,
    Option<ActorId>,
);

type RevokeKeyWire = (ByteArray<KEY_ID_SIZE>, RevocationReason);

/// Version, sequence number, message type, creation time and encoded body.
type InnerMessageWire = (u64, u64, MessageType, u64, ByteBuf);

#[derive(Clone, Serialize, Deserialize)]
#[serde(from = "InnerMessageWire", into = "InnerMessageWire")]
pub(crate) struct InnerMessage {
    pub(crate) version: u64,
    pub(crate) sequence_number: u64,
    pub(crate) message_type: MessageType,
    /// Unix time in milliseconds, as claimed by the signer.
    pub(crate) creation_time: u64,
    pub(crate) body: Vec<u8>,
}

impl From<InnerMessageWire> for InnerMessage {
    fn from(wire: InnerMessageWire) -> Self {
        let (version, sequence_number, message_type, creation_time, body) = wire;

        Self {
            version,
            sequence_number,
            message_type,
            creation_time,
            body: body.into_vec(),
        }
    }
}

impl From<InnerMessage> for InnerMessageWire {
    fn from(inner: InnerMessage) -> Self {
        (
            inner.version,
            inner.sequence_number,
            inner.message_type,
            inner.creation_time,
            ByteBuf::from(inner.body),
        )
    }
}

/// The hash of an encoded inner message.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct InnerHash(ByteArray<HASH_SIZE>);

impl InnerHash {
    pub(crate) fn of(encoded_inner: &[u8]) -> Self {
        Self(ByteArray::new(hash(
            HashDomain::InnerMessage,
            encoded_inner,
        )))
    }
}

/// A message, and the actor it binds the log to if it is the genesis message.
pub(crate) struct Body {
    pub(crate) message: Message,
    pub(crate) genesis_actor: Option<ActorId>,
}

impl Body {
    pub(crate) fn encode(&self) -> Vec<u8> {
        match &self.message {
            Message::AddKey(add) => {
                let wire: AddKeyWire = (
                    ByteArray::new(add.key_id.clone().into()),
                    ByteArray::new(*add.thumbprint.as_bytes()),
                    add.key_type,
                    add.algorithm,
                    add.scope,
                    self.genesis_actor,
                );
                encode(&wire)
            }
            Message::RevokeKey(revoke) => {
                let wire: RevokeKeyWire =
                    (ByteArray::new(revoke.key_id.clone().into()), revoke.reason);
                encode(&wire)
            }
            Message::Application { body, .. } => body.clone(),
        }
    }

    pub(crate) fn decode(message_type: MessageType, bytes: Vec<u8>) -> Option<Self> {
        match message_type {
            MessageType::ADD_KEY => {
                let (key_id, thumbprint, key_type, algorithm, scope, genesis_actor): AddKeyWire =
                    decode(&bytes)?;

                Some(Self {
                    message: Message::AddKey(AddKeyBody {
                        key_id: KeyId::from(key_id.into_array()),
                        thumbprint: CoseKeyThumbprint::from_bytes(thumbprint.into_array()),
                        key_type,
                        algorithm,
                        scope,
                    }),
                    genesis_actor,
                })
            }
            MessageType::REVOKE_KEY => {
                let (key_id, reason): RevokeKeyWire = decode(&bytes)?;

                Some(Self {
                    message: Message::RevokeKey(RevokeKeyBody {
                        key_id: KeyId::from(key_id.into_array()),
                        reason,
                    }),
                    genesis_actor: None,
                })
            }
            message_type => Some(Self {
                message: Message::Application {
                    message_type,
                    body: bytes,
                },
                genesis_actor: None,
            }),
        }
    }
}
