use bitwarden_crypto::{
    CoseKeyThumbprint, CoseKeyThumbprintExt, CoseSerializable, KeyId, PublicKey,
    SignatureAlgorithm, VerifyingKey,
};
use ciborium::Value;

use super::{ActorId, AppendError, EncodedLink, KeyAlgorithm, KeyScope, KeyType, RevocationReason};
use crate::protocol::{
    bytes::{HASH_SIZE, bytes_type},
    encoding::{decode_body, decode_inner_message},
};

/// The label of the key id in a COSE_Key.
/// Ref: <https://www.rfc-editor.org/rfc/rfc9052#section-7.1>
const COSE_KEY_ID_LABEL: i64 = 2;

/// Identifies the kind of action a link records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
        let inner = decode_inner_message(link.inner.as_ref()?).ok()?;
        let body = decode_body(inner.message_type, inner.body)?;
        Some(body.message)
    }
}

pub(crate) struct InnerMessage {
    pub(crate) sequence_number: u64,
    pub(crate) message_type: MessageType,
    /// Unix time in milliseconds, as claimed by the signer.
    pub(crate) creation_time: u64,
    pub(crate) body: Vec<u8>,
}

bytes_type!(
    /// The hash of an encoded inner message.
    pub(crate) InnerHash,
    HASH_SIZE
);

/// A message, and the actor it binds the log to if it is the genesis message.
pub(crate) struct Body {
    pub(crate) message: Message,
    pub(crate) genesis_actor: Option<ActorId>,
}
