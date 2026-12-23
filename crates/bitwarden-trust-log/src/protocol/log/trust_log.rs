use std::marker::PhantomData;

use chrono::{DateTime, Utc};

use super::{
    ActorId, AddKeyBody, AppendError, Body, EncodedLink, InnerMessage, KeyScope, KeyState,
    LinkHash, Message, MessageType, OuterLink, Pin, Registry, Visibility, key_set::KeySet,
};
use crate::protocol::{
    KeyId, Purpose, Signer, Suite,
    encoding::{
        encode_body, encode_inner_message, encode_outer_link, inner_message_hash, outer_link_hash,
    },
};

const GENESIS_SEQUENCE: u64 = 0;

/// The verified state of a trust log.
#[derive(Clone, Debug, PartialEq)]
pub struct TrustLog<S: Suite> {
    head: Pin,
    keys: KeySet,
    messages: Vec<(u64, Message)>,
    suite: PhantomData<S>,
}

impl<S: Suite> TrustLog<S> {
    /// Creates the trust log of `actor`, with the key of `signer` as its first signature key.
    pub fn create(
        actor: ActorId,
        signer: &impl Signer<S>,
        now: DateTime<Utc>,
    ) -> Result<(Self, EncodedLink<S>), AppendError> {
        let add_key = AddKeyBody::signature_key::<S>(&signer.verifying_key()?, KeyScope::Default)?;

        let mut keys = KeySet::default();
        keys.add::<S>(&add_key, GENESIS_SEQUENCE)?;

        let signer_id = add_key.key_id;
        let body = Body {
            message: Message::AddKey(add_key),
            genesis_actor: Some(actor),
        };
        let position = Position {
            sequence: GENESIS_SEQUENCE,
            previous: LinkHash::ZERO,
        };
        let (hash, link) = sign_link(
            position,
            &body,
            Visibility::Public,
            (signer, signer_id),
            now,
        )?;

        let log = Self {
            head: Pin {
                actor,
                sequence: GENESIS_SEQUENCE,
                hash,
            },
            keys,
            messages: vec![(GENESIS_SEQUENCE, body.message)],
            suite: PhantomData,
        };
        Ok((log, link))
    }

    pub(crate) fn from_verified(head: Pin, keys: KeySet, messages: Vec<(u64, Message)>) -> Self {
        Self {
            head,
            keys,
            messages,
            suite: PhantomData,
        }
    }

    /// Appends `message`, signed by `signer`, and returns the link to upload. The log is unchanged
    /// if an error is returned.
    ///
    /// Keep a copy of the log from before the append until the server accepts the link. If it is
    /// refused, sync and append again from that copy.
    pub fn append(
        &mut self,
        message: Message,
        signer: &impl Signer<S>,
        now: DateTime<Utc>,
        registry: &Registry,
    ) -> Result<EncodedLink<S>, AppendError> {
        let visibility = visibility(&message, registry)?;
        let signer_id = self.signer_id(signer)?;
        let sequence = self.head.sequence + 1;

        let mut keys = self.keys.clone();
        keys.apply::<S>(&message, sequence, &signer_id)?;

        let body = Body {
            message,
            genesis_actor: None,
        };
        let position = Position {
            sequence,
            previous: self.head.hash,
        };
        let (hash, link) = sign_link(position, &body, visibility, (signer, signer_id), now)?;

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

    /// Returns the key id of `signer` if it may sign the next link.
    fn signer_id(&self, signer: &impl Signer<S>) -> Result<KeyId, AppendError> {
        let key = AddKeyBody::signature_key::<S>(&signer.verifying_key()?, KeyScope::Default)?;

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

/// Builds and signs the link carrying `body`. Returns an error if the signature is not made by the
/// key `signer_id`.
fn sign_link<S: Suite>(
    position: Position,
    body: &Body,
    visibility: Visibility,
    (signer, signer_id): (&impl Signer<S>, KeyId),
    now: DateTime<Utc>,
) -> Result<(LinkHash, EncodedLink<S>), AppendError> {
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
        inner_message_hash: inner_message_hash::<S>(&inner),
        message_type,
        visibility,
    });

    let hash = outer_link_hash::<S>(&outer);
    let signature = signer.sign(Purpose::TrustLogLink, hash.as_bytes())?;
    if S::signed_by(&signature) != Some(signer_id) {
        return Err(AppendError::SignerNotValid);
    }

    let link = EncodedLink {
        outer,
        signature: Some(signature),
        inner: Some(inner),
    };
    Ok((hash, link))
}
