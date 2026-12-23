use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};

use super::{
    ActorId, Body, EncodedLink, InnerMessage, KeyScope, KeyType, LinkHash, Message, MessageType,
    OuterLink, Pin, Registry, TrustLog, VerifyError, VerifyErrorReason, Visibility,
    key_set::KeySet,
};
use crate::protocol::{
    KeyId, Purpose, Suite, Thumbprint,
    encoding::{
        decode_body, decode_inner_message, decode_outer_link, inner_message_hash, outer_link_hash,
    },
};

const GENESIS_SEQUENCE: u64 = 0;

/// Public keys by thumbprint.
type VerifyingKeys<'a, S> = BTreeMap<Thumbprint, &'a <S as Suite>::VerifyingKey>;

/// Which links are replayed in full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Replay {
    /// Every link.
    Full,
    /// Links of the given types, and all key events. For other links, only the head's signature is
    /// needed.
    Sparse {
        /// The message types to replay.
        types: BTreeSet<MessageType>,
    },
}

impl Replay {
    fn includes(&self, message_type: MessageType) -> bool {
        match self {
            Replay::Full => true,
            Replay::Sparse { types } => {
                message_type.is_key_event() || types.contains(&message_type)
            }
        }
    }
}

/// What the first read of a log must show. Later reads are checked against the [`Pin`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// The log of another actor. The first log served is trusted.
    FirstContact,
    /// The actor's own log. One of these keys must have signed a link.
    ///
    /// A key that was only added is not enough, because a server can add any key to a log of its
    /// own. Sparse replay counts only the signatures it verifies.
    SignedBy(Vec<Thumbprint>),
}

impl Anchor {
    fn accepts(&self, signer: &Thumbprint) -> bool {
        match self {
            Anchor::FirstContact => true,
            Anchor::SignedBy(keys) => keys.contains(signer),
        }
    }
}

/// Verifies trust logs served by an untrusted server.
#[derive(Clone, Debug)]
pub struct Verifier<'a, S: Suite> {
    /// The expected owner of the log.
    pub actor: ActorId,
    /// The message types that may occur on the log.
    pub registry: &'a Registry,
    /// The public signature keys of the actor, as served by the server.
    pub keys: &'a [S::VerifyingKey],
    /// The most confidential visibility the reader may read.
    pub entitlement: Visibility,
    /// A position the log must contain.
    pub pin: Option<Pin>,
    /// What the log must show if there is no pin.
    pub anchor: Anchor,
}

impl<S: Suite> Verifier<'_, S> {
    /// Verifies the complete outer chain in `links` and returns the resulting state.
    ///
    /// Logs replayed links at debug level, and skipped links at trace level.
    pub fn verify(
        &self,
        links: &[EncodedLink<S>],
        replay: Replay,
    ) -> Result<TrustLog<S>, VerifyError> {
        tracing::debug!(
            actor = ?self.actor,
            links = links.len(),
            ?replay,
            entitlement = ?self.entitlement,
            pin = ?self.pin,
            "Replaying trust log"
        );

        let result = self.replay(links, replay);
        match &result {
            Ok(log) => {
                let head = log.head();
                tracing::debug!(
                    sequence = head.sequence,
                    hash = ?head.hash,
                    "Verified trust log"
                );
            }
            Err(error) => {
                tracing::debug!(
                    sequence = error.sequence,
                    reason = ?error.reason,
                    "Rejected trust log"
                );
            }
        }
        result
    }

    fn replay(&self, links: &[EncodedLink<S>], replay: Replay) -> Result<TrustLog<S>, VerifyError> {
        let mut verification = Verification {
            verifier: self,
            verifying_keys: self.verifying_keys(),
            replay,
            head: None,
            is_anchored: false,
            keys: KeySet::default(),
            messages: Vec::new(),
        };

        for (index, link) in links.iter().enumerate() {
            let sequence = index as u64;
            let place = if index + 1 == links.len() {
                Place::Head
            } else {
                Place::Interior
            };

            verification
                .apply(sequence, link, place)
                .map_err(|reason| VerifyError { sequence, reason })?;
        }

        verification.finish()
    }

    /// Returns the provided keys a link can be signed with, by thumbprint.
    fn verifying_keys(&self) -> VerifyingKeys<'_, S> {
        self.keys
            .iter()
            .filter_map(|key| Some((S::identify(key)?.thumbprint, key)))
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Interior,
    Head,
}

/// The state of a verification in progress.
struct Verification<'a, S: Suite> {
    verifier: &'a Verifier<'a, S>,
    verifying_keys: VerifyingKeys<'a, S>,
    replay: Replay,
    head: Option<Pin>,
    /// Whether a verified signature is by a key the anchor accepts.
    is_anchored: bool,
    keys: KeySet,
    messages: Vec<(u64, Message)>,
}

impl<S: Suite> Verification<'_, S> {
    fn apply(
        &mut self,
        sequence: u64,
        link: &EncodedLink<S>,
        place: Place,
    ) -> Result<(), VerifyErrorReason> {
        let hash = outer_link_hash::<S>(&link.outer);
        let outer = self.check_outer(sequence, link)?;
        self.check_pin(sequence, hash)?;

        // Sparse replay would skip a genesis link of an application type.
        if sequence == GENESIS_SEQUENCE && outer.message_type != MessageType::ADD_KEY {
            return Err(VerifyErrorReason::InvalidBody);
        }

        let inner = check_inner(&outer, link)?;
        let is_replayed = self.replay.includes(outer.message_type);

        // Skipped link: the head's signature commits to it through the hash chain.
        if !is_replayed {
            if place == Place::Head {
                self.check_signature(link, hash)?;
            }
            tracing::trace!(
                sequence,
                message_type = ?outer.message_type,
                visibility = ?outer.visibility,
                "Skipped link"
            );
            self.advance(sequence, hash);
            return Ok(());
        }

        let creation_time = inner.as_ref().map(|inner| inner.creation_time);
        let body = match inner {
            Some(inner) => Some(
                decode_body::<S>(inner.message_type, inner.body)
                    .ok_or(VerifyErrorReason::InvalidBody)?,
            ),
            None if outer.visibility <= self.verifier.entitlement => {
                return Err(VerifyErrorReason::MissingInner);
            }
            None => None,
        };

        // The genesis link introduces the key that signs it.
        if sequence == GENESIS_SEQUENCE {
            self.apply_genesis(body.as_ref())?;
        }
        let signer = self.check_signature(link, hash)?;

        if let Some(body) = body {
            if sequence > GENESIS_SEQUENCE {
                self.apply_body(sequence, &body, &signer)?;
            }
            tracing::debug!(
                sequence,
                claimed_time = ?creation_time.and_then(to_date_time),
                ?signer,
                visibility = ?outer.visibility,
                event = ?body.message,
                "Replayed link"
            );
            self.messages.push((sequence, body.message));
        } else {
            tracing::debug!(
                sequence,
                ?signer,
                visibility = ?outer.visibility,
                message_type = ?outer.message_type,
                "Replayed link with withheld message"
            );
        }

        self.advance(sequence, hash);
        Ok(())
    }

    /// Checks everything a link must satisfy whether or not it is replayed.
    fn check_outer(
        &self,
        sequence: u64,
        link: &EncodedLink<S>,
    ) -> Result<OuterLink, VerifyErrorReason> {
        let outer = decode_outer_link(&link.outer)?;

        if outer.sequence_number != sequence {
            return Err(VerifyErrorReason::SequenceGap);
        }

        let previous = self.head.map_or(LinkHash::ZERO, |head| head.hash);
        if outer.previous_outer_link_hash != previous {
            return Err(VerifyErrorReason::BrokenChain);
        }

        let visibility = self
            .verifier
            .registry
            .visibility(outer.message_type)
            .ok_or(VerifyErrorReason::UnknownType)?;
        if outer.visibility != visibility {
            return Err(VerifyErrorReason::VisibilityMismatch);
        }

        Ok(outer)
    }

    fn check_pin(&self, sequence: u64, hash: LinkHash) -> Result<(), VerifyErrorReason> {
        let Some(pin) = self.verifier.pin else {
            return Ok(());
        };

        if pin.sequence == sequence && pin.hash != hash {
            return Err(VerifyErrorReason::PinMismatch);
        }
        Ok(())
    }

    /// Checks that the link is signed by a key that may sign it, and returns the key's id.
    fn check_signature(
        &mut self,
        link: &EncodedLink<S>,
        hash: LinkHash,
    ) -> Result<KeyId, VerifyErrorReason> {
        let signature = link
            .signature
            .as_ref()
            .ok_or(VerifyErrorReason::MissingSignature)?;
        let key_id = S::signed_by(signature).ok_or(VerifyErrorReason::InvalidSignature)?;

        let signer = self.keys.signer(&key_id)?;
        let verifying_key = self
            .verifying_keys
            .get(&signer.thumbprint)
            .ok_or(VerifyErrorReason::UnknownKey)?;

        S::verify(
            verifying_key,
            signature,
            Purpose::TrustLogLink,
            hash.as_bytes(),
        )
        .map_err(|_| VerifyErrorReason::InvalidSignature)?;

        self.is_anchored |= self.verifier.anchor.accepts(&signer.thumbprint);
        Ok(key_id)
    }

    /// Checks that the log belongs to the expected actor, and adds its first key.
    fn apply_genesis(&mut self, body: Option<&Body>) -> Result<(), VerifyErrorReason> {
        let Some(Body {
            message: Message::AddKey(add_key),
            genesis_actor: Some(actor),
        }) = body
        else {
            return Err(VerifyErrorReason::InvalidBody);
        };

        if *actor != self.verifier.actor {
            return Err(VerifyErrorReason::WrongActor);
        }

        let can_sign = add_key.key_type == KeyType::Signature && add_key.scope == KeyScope::Default;
        if !can_sign {
            return Err(VerifyErrorReason::InvalidBody);
        }

        self.keys.add::<S>(add_key, GENESIS_SEQUENCE)?;
        Ok(())
    }

    fn apply_body(
        &mut self,
        sequence: u64,
        body: &Body,
        signer: &KeyId,
    ) -> Result<(), VerifyErrorReason> {
        if body.genesis_actor.is_some() {
            return Err(VerifyErrorReason::InvalidBody);
        }

        self.keys.apply::<S>(&body.message, sequence, signer)?;
        Ok(())
    }

    fn advance(&mut self, sequence: u64, hash: LinkHash) {
        self.head = Some(Pin {
            actor: self.verifier.actor,
            sequence,
            hash,
        });
    }

    fn finish(self) -> Result<TrustLog<S>, VerifyError> {
        let Some(head) = self.head else {
            return Err(VerifyError {
                sequence: GENESIS_SEQUENCE,
                reason: VerifyErrorReason::Empty,
            });
        };

        let pin_is_missing = self
            .verifier
            .pin
            .is_some_and(|pin| pin.actor != head.actor || pin.sequence > head.sequence);
        if pin_is_missing {
            return Err(VerifyError {
                sequence: head.sequence,
                reason: VerifyErrorReason::PinMismatch,
            });
        }

        if self.verifier.pin.is_none() && !self.is_anchored {
            return Err(VerifyError {
                sequence: head.sequence,
                reason: VerifyErrorReason::NotAnchored,
            });
        }

        Ok(TrustLog::from_verified(head, self.keys, self.messages))
    }
}

/// Converts Unix time in milliseconds. Returns `None` if it is out of range.
fn to_date_time(milliseconds: u64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_millis(i64::try_from(milliseconds).ok()?)
}

/// Decodes the inner message, if served, and checks that the outer link commits to it.
fn check_inner<S: Suite>(
    outer: &OuterLink,
    link: &EncodedLink<S>,
) -> Result<Option<InnerMessage>, VerifyErrorReason> {
    let Some(encoded) = &link.inner else {
        return Ok(None);
    };

    if inner_message_hash::<S>(encoded) != outer.inner_message_hash {
        return Err(VerifyErrorReason::InnerMismatch);
    }

    let inner = decode_inner_message(encoded)?;
    let is_bound =
        inner.sequence_number == outer.sequence_number && inner.message_type == outer.message_type;
    if !is_bound {
        return Err(VerifyErrorReason::InnerMismatch);
    }

    Ok(Some(inner))
}
