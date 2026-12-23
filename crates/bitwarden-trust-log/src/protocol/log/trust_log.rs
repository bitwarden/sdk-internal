use bitwarden_crypto::{KeyId, KeySlotIds, KeyStoreContext, SigningNamespace};
use chrono::{DateTime, Utc};
use serde_bytes::ByteArray;

use super::{
    ActorId, AddKeyBody, AppendError, Body, EncodedLink, InnerMessage, KeyScope, KeyState,
    LinkHash, Message, MessageType, OuterLink, Pin, Registry, Visibility, key_set::KeySet,
};
use crate::protocol::encoding::{
    encode_body, encode_inner_message, encode_outer_link, inner_message_hash, outer_link_hash,
};

const GENESIS_SEQUENCE: u64 = 0;

/// The verified state of a trust log.
#[derive(Clone, Debug, PartialEq)]
pub struct TrustLog {
    head: Pin,
    keys: KeySet,
    messages: Vec<(u64, Message)>,
}

impl TrustLog {
    /// Creates the trust log of `actor`, with `key` as its first signature key.
    pub fn create<Ids: KeySlotIds>(
        actor: ActorId,
        key: Ids::Signing,
        now: DateTime<Utc>,
        ctx: &KeyStoreContext<Ids>,
    ) -> Result<(Self, EncodedLink), AppendError> {
        let add_key = AddKeyBody::signature_key(&ctx.get_verifying_key(key)?, KeyScope::Default)?;

        let mut keys = KeySet::default();
        keys.add(&add_key, GENESIS_SEQUENCE)?;

        let body = Body {
            message: Message::AddKey(add_key),
            genesis_actor: Some(actor),
        };
        let position = Position {
            sequence: GENESIS_SEQUENCE,
            previous: LinkHash::ZERO,
        };
        let (hash, link) = sign_link(position, &body, Visibility::Public, key, now, ctx)?;

        let log = Self {
            head: Pin {
                actor,
                sequence: GENESIS_SEQUENCE,
                hash,
            },
            keys,
            messages: vec![(GENESIS_SEQUENCE, body.message)],
        };
        Ok((log, link))
    }

    pub(crate) fn from_verified(head: Pin, keys: KeySet, messages: Vec<(u64, Message)>) -> Self {
        Self {
            head,
            keys,
            messages,
        }
    }

    /// Appends `message`, signed by `key`, and returns the link to upload. The log is unchanged if
    /// an error is returned.
    ///
    /// Keep a copy of the log from before the append until the server accepts the link. If it is
    /// refused, sync and append again from that copy.
    pub fn append<Ids: KeySlotIds>(
        &mut self,
        message: Message,
        key: Ids::Signing,
        now: DateTime<Utc>,
        registry: &Registry,
        ctx: &KeyStoreContext<Ids>,
    ) -> Result<EncodedLink, AppendError> {
        let visibility = visibility(&message, registry)?;
        let signer = self.signer(key, ctx)?;
        let sequence = self.head.sequence + 1;

        let mut keys = self.keys.clone();
        keys.apply(&message, sequence, &signer)?;

        let body = Body {
            message,
            genesis_actor: None,
        };
        let position = Position {
            sequence,
            previous: self.head.hash,
        };
        let (hash, link) = sign_link(position, &body, visibility, key, now, ctx)?;

        self.head = Pin {
            sequence,
            hash,
            ..self.head
        };
        self.keys = keys;
        self.messages.push((sequence, body.message));
        Ok(link)
    }

    /// Returns the position of the last link.
    pub fn head(&self) -> Pin {
        self.head
    }

    /// Returns every key added to the log, including revoked keys.
    pub fn keys(&self) -> &[KeyState] {
        self.keys.as_slice()
    }

    /// Returns the key if it was valid at `sequence`.
    pub fn key_at(&self, key_id: &KeyId, sequence: u64) -> Option<&KeyState> {
        if sequence > self.head.sequence {
            return None;
        }

        self.keys
            .get(key_id)
            .filter(|key| key.is_valid_at(sequence))
    }

    /// Returns the replayed messages with their sequence numbers. Leaves out messages that were
    /// skipped or withheld.
    pub fn messages(&self) -> &[(u64, Message)] {
        &self.messages
    }

    /// Returns the id of `key` if it may sign the next link.
    fn signer<Ids: KeySlotIds>(
        &self,
        key: Ids::Signing,
        ctx: &KeyStoreContext<Ids>,
    ) -> Result<KeyId, AppendError> {
        let key = AddKeyBody::signature_key(&ctx.get_verifying_key(key)?, KeyScope::Default)?;

        // Verifiers find the signer by the key id in the signature, then check its thumbprint.
        if self.keys.signer(&key.key_id)?.thumbprint != key.thumbprint {
            return Err(AppendError::SignerNotValid);
        }

        Ok(key.key_id)
    }
}

/// Returns the visibility of a message, or an error if its type is not registered. An application
/// message cannot claim a built-in type.
fn visibility(message: &Message, registry: &Registry) -> Result<Visibility, AppendError> {
    let message_type = message.message_type();

    let is_disguised_key_event =
        matches!(message, Message::Application { .. }) && message_type.is_key_event();
    if is_disguised_key_event {
        return Err(AppendError::UnknownType(message_type));
    }

    registry
        .visibility(message_type)
        .ok_or(AppendError::UnknownType(message_type))
}

struct Position {
    sequence: u64,
    previous: LinkHash,
}

/// Builds and signs the link carrying `body`.
fn sign_link<Ids: KeySlotIds>(
    position: Position,
    body: &Body,
    visibility: Visibility,
    key: Ids::Signing,
    now: DateTime<Utc>,
    ctx: &KeyStoreContext<Ids>,
) -> Result<(LinkHash, EncodedLink), AppendError> {
    let message_type: MessageType = body.message.message_type();

    let inner = encode_inner_message(&InnerMessage {
        sequence_number: position.sequence,
        message_type,
        creation_time: u64::try_from(now.timestamp_millis())
            .map_err(|_| AppendError::InvalidTime)?,
        body: encode_body(body),
    });
    let outer = encode_outer_link(&OuterLink {
        sequence_number: position.sequence,
        previous_outer_link_hash: position.previous,
        inner_message_hash: inner_message_hash(&inner),
        message_type,
        visibility,
    });

    let hash = outer_link_hash(&outer);
    let signature = ctx.sign(
        key,
        &ByteArray::new(*hash.as_bytes()),
        &SigningNamespace::TrustLog,
    )?;

    let link = EncodedLink {
        outer,
        signature: Some(signature),
        inner: Some(inner),
    };
    Ok((hash, link))
}
