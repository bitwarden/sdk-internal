use std::collections::{BTreeMap, BTreeSet};

use bitwarden_crypto::{
    CoseKeyThumbprintExt, KeyId, SignatureAlgorithm, SignedObject, SigningNamespace, VerifyingKey,
};
use chrono::{DateTime, Utc};
use serde_bytes::ByteArray;

use crate::{
    ActorId, EncodedLink, KeyScope, KeyType, LinkHash, Message, MessageType, Pin, Registry,
    TrustLog, VerifyError, VerifyErrorReason, Visibility,
    encoding::{HASH_SIZE, decode, decode_version},
    key_set::KeySet,
    link::{OuterLink, VERSION},
    message::{Body, InnerHash, InnerMessage},
};

const GENESIS_SEQUENCE: u64 = 0;

/// Public keys by thumbprint.
type VerifyingKeys<'a> = BTreeMap<[u8; HASH_SIZE], &'a VerifyingKey>;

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

/// Verifies trust logs served by an untrusted server.
#[derive(Clone, Debug)]
pub struct Verifier<'a> {
    /// The expected owner of the log.
    pub actor: ActorId,
    /// The message types that may occur on the log.
    pub registry: &'a Registry,
    /// The public signature keys of the actor, as served by the server.
    pub keys: &'a [VerifyingKey],
    /// The most confidential visibility the reader may read.
    pub entitlement: Visibility,
    /// A position the log must contain.
    pub pin: Option<Pin>,
}

impl Verifier<'_> {
    /// Verifies the complete outer chain in `links` and returns the resulting state.
    ///
    /// Logs replayed links at debug level, and skipped links at trace level.
    pub fn verify(&self, links: &[EncodedLink], replay: Replay) -> Result<TrustLog, VerifyError> {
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

    fn replay(&self, links: &[EncodedLink], replay: Replay) -> Result<TrustLog, VerifyError> {
        let mut verification = Verification {
            verifier: self,
            verifying_keys: self.verifying_keys(),
            replay,
            head: None,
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
    fn verifying_keys(&self) -> VerifyingKeys<'_> {
        self.keys
            .iter()
            .filter(|key| key.algorithm() == SignatureAlgorithm::MlDsa44)
            .filter_map(|key| Some((*key.thumbprint().ok()?.as_bytes(), key)))
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Interior,
    Head,
}

/// The state of a verification in progress.
struct Verification<'a> {
    verifier: &'a Verifier<'a>,
    verifying_keys: VerifyingKeys<'a>,
    replay: Replay,
    head: Option<Pin>,
    keys: KeySet,
    messages: Vec<(u64, Message)>,
}

impl Verification<'_> {
    fn apply(
        &mut self,
        sequence: u64,
        link: &EncodedLink,
        place: Place,
    ) -> Result<(), VerifyErrorReason> {
        let hash = LinkHash::of(&link.outer);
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
                Body::decode(inner.message_type, inner.body)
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
        link: &EncodedLink,
    ) -> Result<OuterLink, VerifyErrorReason> {
        check_version(&link.outer)?;
        let outer: OuterLink = decode(&link.outer).ok_or(VerifyErrorReason::InvalidEncoding)?;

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
        &self,
        link: &EncodedLink,
        hash: LinkHash,
    ) -> Result<KeyId, VerifyErrorReason> {
        let signature: &SignedObject = link
            .signature
            .as_ref()
            .ok_or(VerifyErrorReason::MissingSignature)?;
        let key_id = signature
            .signed_by_id()
            .map_err(|_| VerifyErrorReason::InvalidSignature)?;

        let signer = self.keys.signer(&key_id)?;
        let verifying_key = self
            .verifying_keys
            .get(signer.thumbprint.as_bytes())
            .ok_or(VerifyErrorReason::UnknownKey)?;

        let signed_hash: ByteArray<HASH_SIZE> = signature
            .verify_and_unwrap(verifying_key, &SigningNamespace::TrustLog)
            .map_err(|_| VerifyErrorReason::InvalidSignature)?;
        if signed_hash.into_array() != *hash.as_bytes() {
            return Err(VerifyErrorReason::InvalidSignature);
        }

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

        self.keys.add(add_key, GENESIS_SEQUENCE)?;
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

        self.keys.apply(&body.message, sequence, signer)?;
        Ok(())
    }

    fn advance(&mut self, sequence: u64, hash: LinkHash) {
        self.head = Some(Pin {
            actor: self.verifier.actor,
            sequence,
            hash,
        });
    }

    fn finish(self) -> Result<TrustLog, VerifyError> {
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

        Ok(TrustLog::from_verified(head, self.keys, self.messages))
    }
}

/// Converts Unix time in milliseconds. Returns `None` if it is out of range.
fn to_date_time(milliseconds: u64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_millis(i64::try_from(milliseconds).ok()?)
}

/// Checks the version, which is the first element in every version of the structures.
fn check_version(encoded: &[u8]) -> Result<(), VerifyErrorReason> {
    let version = decode_version(encoded).ok_or(VerifyErrorReason::InvalidEncoding)?;

    if version != VERSION {
        return Err(VerifyErrorReason::UnsupportedVersion);
    }
    Ok(())
}

/// Decodes the inner message, if served, and checks that the outer link commits to it.
fn check_inner(
    outer: &OuterLink,
    link: &EncodedLink,
) -> Result<Option<InnerMessage>, VerifyErrorReason> {
    let Some(encoded) = &link.inner else {
        return Ok(None);
    };

    if InnerHash::of(encoded) != outer.inner_message_hash {
        return Err(VerifyErrorReason::InnerMismatch);
    }

    check_version(encoded)?;
    let inner: InnerMessage = decode(encoded).ok_or(VerifyErrorReason::InvalidEncoding)?;

    let is_bound =
        inner.sequence_number == outer.sequence_number && inner.message_type == outer.message_type;
    if !is_bound {
        return Err(VerifyErrorReason::InnerMismatch);
    }

    Ok(Some(inner))
}
