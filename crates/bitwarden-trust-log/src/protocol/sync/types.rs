use bitwarden_crypto::{CoseKeyBytes, VerifyingKey};

use super::{Assurance, CentralState};
use crate::protocol::{
    central::EpochProof,
    log::{ActorId, AddKeyBody, EncodedLink, KeyType, Message, Pin, Replay, TrustLog, Visibility},
};

/// How a log is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reader {
    /// Which links are replayed in full.
    pub replay: Replay,
    /// The most confidential visibility the reader may read.
    pub entitlement: Visibility,
}

/// What to fetch from the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchRequest {
    /// The owner of the log.
    pub actor: ActorId,
    /// The links to serve with signature and inner message. Sparse replay also needs those of all
    /// key events, and the signature of the last link.
    pub replay: Replay,
    /// Prove the entries of the log in the central log, from this sequence number up to and
    /// including the one after the last link. `None` if no proof is needed.
    pub prove_from: Option<u64>,
}

/// What the server answers to a [`FetchRequest`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fetched {
    /// The log.
    pub log: ServedLog,
    /// The proof that everyone is shown the same log. `None` if there is none.
    pub proof: Option<EpochProof>,
}

/// A log as served. It has no links if the actor has no log.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ServedLog {
    /// Every link of the log, in order.
    pub links: Vec<EncodedLink>,
    /// The public signature keys of the actor, including revoked keys.
    pub keys: Vec<CoseKeyBytes>,
}

/// A signed link to upload.
#[derive(Clone, Debug, PartialEq)]
pub struct Submission {
    /// The link.
    pub link: EncodedLink,
    /// The public signature key the link adds, if any.
    pub new_key: Option<CoseKeyBytes>,
}

/// How the server answered a submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// The link is on the log.
    Accepted,
    /// The position of the link is taken.
    Conflict,
    /// The server refuses the link, and will refuse it again.
    Rejected,
}

/// What is stored for one actor.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredLog {
    /// The last verified position. `None` until the log has a link.
    pub pin: Option<Pin>,
    /// The log up to the pin.
    pub served: ServedLog,
    /// How the log was read.
    pub reader: Reader,
    /// A signed link the server has not confirmed.
    pub pending: Option<Submission>,
    /// What the central log said about the log. `None` if it was never compared.
    pub central: Option<CentralState>,
}

/// What to append.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Draft {
    /// The first link, which adds the signing key.
    Genesis,
    /// A message on an existing log.
    Message {
        /// The message.
        message: Message,
        /// The public key, if the message adds a signature key.
        new_key: Option<VerifyingKey>,
    },
}

impl Draft {
    /// Returns whether a public key is given exactly when the message needs one, and matches it.
    pub(super) fn has_matching_key(&self) -> bool {
        let Self::Message { message, new_key } = self else {
            return true;
        };

        let added = match message {
            Message::AddKey(add_key) if add_key.key_type == KeyType::Signature => Some(add_key),
            _ => None,
        };

        match (added, new_key) {
            (None, None) => true,
            (Some(added), Some(key)) => {
                AddKeyBody::signature_key(key, added.scope).is_ok_and(|expected| expected == *added)
            }
            _ => false,
        }
    }
}

/// What happened to the message that was signed but not confirmed.
#[derive(Clone, Debug, PartialEq)]
pub enum Outbox {
    /// No message was waiting.
    Empty,
    /// The message is on the log.
    Published(Message),
    /// The message may or may not reach the log. The next pull tries to send the same link again.
    Pending(Message),
    /// The message was refused or overtaken, and is no longer stored. The server can still add a
    /// refused link to the log.
    Dropped(Message),
}

/// The result of a pull.
#[derive(Clone, Debug, PartialEq)]
pub struct Synced {
    /// The verified log. `None` if the server says that the actor has no log. This is
    /// verified only if [`Synced::assurance`] is [`Assurance::Proven`].
    pub log: Option<TrustLog>,
    /// What happened to the message left over from an earlier append.
    pub outbox: Outbox,
    /// Whether everyone is shown the same log.
    pub assurance: Assurance,
}

/// The result of an append.
#[derive(Clone, Debug, PartialEq)]
pub struct Appended {
    /// The log with the new message.
    pub log: TrustLog,
    /// Whether everyone was shown the same log before the append.
    pub assurance: Assurance,
}
