//! The rules that the IPC client and its crypto providers must keep.
//!
//! Each rule is one plain function over a small view of what the system shows from the outside:
//! what each side sent, delivered, and got back from its sends, which keys it holds, and what
//! nothing can change any more. The model checks evaluate the rules in every state that a model
//! reaches (`harness/*_model.rs`). The replay tests evaluate the same functions on the real
//! clients after each replayed path, and compare the outcome with the model's.

use crate::rpc::response_message::RPC_RESPONSE_PAYLOAD_TYPE_NAME;

/// How a send from the app ended, as far as the rules need to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SendOutcome {
    Waiting,
    Succeeded,
    Failed,
}

// Two peers that send to each other over one crypto provider each.

/// A peer delivers only what the other peer sent, each message at most once, and in the order it
/// was sent. Messages may be missing.
///
/// Why: the app sees a stream from each peer. A duplicate or a reordered message is a wrong
/// stream, not only a lost message.
pub(crate) fn delivered_in_send_order<T: PartialEq>(sent_by_peer: &[T], delivered: &[T]) -> bool {
    let mut sent = sent_by_peer.iter();
    delivered
        .iter()
        .all(|message| sent.any(|candidate| candidate == message))
}

/// Once nothing can change any more, every send that succeeded was delivered to the peer.
///
/// Why: `Ok` from a send must mean that the message arrives, unless the network loses it. A send
/// that returns `Ok` for a message that the peer drops is a silent loss.
pub(crate) fn succeeded_sends_are_delivered<T: PartialEq>(
    sent: &[T],
    outcomes: &[SendOutcome],
    delivered_by_peer: &[T],
) -> bool {
    sent.iter().zip(outcomes).all(|(message, outcome)| {
        *outcome != SendOutcome::Succeeded || delivered_by_peer.contains(message)
    })
}

/// Once nothing can change any more, two peers that both hold keys hold the same keys.
///
/// Why: with different keys, every frame fails to decrypt, and both sides keep resetting.
pub(crate) fn keys_agree<K: PartialEq>(a: Option<K>, b: Option<K>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

/// Once nothing can change any more, both peers hold keys or neither does.
///
/// Why: a peer that holds keys sends at once, and a peer without keys cannot read the frames, so
/// a one-sided session loses messages until the next reset.
pub(crate) fn no_one_sided_session<K>(a: &Option<K>, b: &Option<K>) -> bool {
    a.is_some() == b.is_some()
}

/// Once nothing can change any more, no send waits.
///
/// Why: a send that waits for a handshake that nothing can finish blocks its caller forever.
pub(crate) fn no_send_waits(outcomes: &[SendOutcome]) -> bool {
    outcomes
        .iter()
        .all(|outcome| *outcome != SendOutcome::Waiting)
}

// Two clients with their API calls.

/// Every API call completes at most once.
///
/// Why: a second completion goes to a caller that already has its answer, or to nobody.
pub(crate) fn every_call_completes_at_most_once(completions: &[u8]) -> bool {
    completions.iter().all(|count| *count <= 1)
}

/// Once nothing can change any more, every API call has completed.
///
/// Why: a call that never completes blocks its caller forever.
pub(crate) fn every_call_completes(completions: &[u8]) -> bool {
    completions.iter().all(|count| *count == 1)
}

/// A stopped client writes nothing.
///
/// Why: an app stops a client to end all traffic, for example on logout.
pub(crate) fn a_stopped_client_writes_nothing(wrote_while_stopped: bool) -> bool {
    !wrote_while_stopped
}

/// A stopped client delivers nothing, to subscriptions or to RPC handlers.
///
/// Why: after a stop, the app expects no more callbacks.
pub(crate) fn a_stopped_client_delivers_nothing(delivered_while_stopped: bool) -> bool {
    !delivered_while_stopped
}

/// Every message that a client received equals a message that the other client sent to it, and
/// no message arrives more often than it was sent. For a fragmented message, this means that its
/// fragments were put back together completely, in order, and without fragments of another
/// message.
///
/// Why: the app must get exactly the bytes and topic that the other side sent.
pub(crate) fn every_received_message_was_sent<M: PartialEq>(
    sent_by_peer: &[M],
    received: &[M],
) -> bool {
    received.iter().all(|message| {
        let count = |messages: &[M]| messages.iter().filter(|m| *m == message).count();
        count(received) <= count(sent_by_peer)
    })
}

/// A client receives an RPC response only on a response topic of a request that it sent.
///
/// Why: a response that reaches another client leaks its answer, and the requester waits.
pub(crate) fn rpc_responses_reach_only_their_requester<'a>(
    requested_response_topics: &[String],
    delivered_topics: impl IntoIterator<Item = Option<&'a str>>,
) -> bool {
    delivered_topics
        .into_iter()
        .flatten()
        .filter(|topic| topic.starts_with(RPC_RESPONSE_PAYLOAD_TYPE_NAME))
        .all(|topic| requested_response_topics.iter().any(|t| t == topic))
}

/// An incomplete message that its reassembly timer discarded is never delivered.
///
/// Why: the timer frees the memory of a sender that stopped mid-message. Its later fragments must
/// not complete the message.
pub(crate) fn expired_messages_are_never_delivered<K: PartialEq>(
    expired: &[K],
    delivered: &[K],
) -> bool {
    expired.iter().all(|key| !delivered.contains(key))
}
