//! The seam between the IPC client and an encryption scheme.
//!
//! ```text
//!   client core ──► CryptoProvider (one per peer) ──┬──► NoEncryptionCryptoProvider
//!                                                   └──► NoiseCryptoProvider ──► NoiseHandshakeCrypto
//!                                                                                (real or fake keys)
//! ```

use std::{fmt::Debug, hash::Hash, time::Duration};

/// Identifies one send from the app. The client completes the send with the same id.
pub(crate) type SendId = u8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SendError {
    /// The provider could not set up its keys before its timer fired.
    Timeout,
    /// The backend write failed.
    WriteFailed,
    /// The keys that this send waited for were dropped before the send went out.
    Reset,
    /// The client stopped while the send waited.
    Stopped,
}

pub(crate) type SendResult = Result<(), SendError>;

/// Bytes and the topic they travel with. The topic is never encrypted: it travels in clear next to
/// the bytes, so that the backend and the receiver can route by it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Message {
    pub(crate) payload: Vec<u8>,
    pub(crate) topic: Option<String>,
}

impl Message {
    pub(crate) fn new(payload: Vec<u8>, topic: Option<String>) -> Self {
        Self { payload, topic }
    }
}

/// The encryption of the messages to and from one peer.
///
/// This is the point where the IPC framework plugs in an encryption scheme. The client holds one
/// instance per peer and depends only on this trait: it knows nothing about handshakes or keys.
/// An implementation is a synchronous state machine: [`handle`](Self::handle) applies one event
/// and returns the actions for the client to perform, in order.
pub(crate) trait CryptoProvider {
    /// Given with a write, and handed back with its result, so that the provider knows which
    /// write completed.
    type WriteTag;
    /// The provider's timers. Several can run at once. Starting a timer that runs restarts it.
    type Timer: Clone + Eq + Ord + Hash + Debug;

    /// The largest payload that one send carries. The client splits larger payloads into
    /// fragments of at most this size.
    fn max_payload_len(&self) -> usize;

    fn handle(
        &mut self,
        event: CryptoEvent<Self::WriteTag, Self::Timer>,
    ) -> Vec<CryptoAction<Self::WriteTag, Self::Timer>>;
}

/// Something that happened to a [`CryptoProvider`].
pub(crate) enum CryptoEvent<W, T> {
    /// The app sends `message` to the peer.
    Send { id: SendId, message: Message },
    /// A frame from the peer: its raw bytes and topic, as the backend received them.
    Received(Message),
    /// A timer that the provider started fired, and was not cancelled or restarted since.
    TimerFired(T),
    /// A write that the provider asked for completed.
    WriteCompleted { tag: W, ok: bool },
    /// The client stops. Sends that wait fail.
    Stop,
}

/// Something the client must do for a [`CryptoProvider`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CryptoAction<W, T> {
    /// Write the frame to the backend, after all earlier writes, and report the result as
    /// [`CryptoEvent::WriteCompleted`] with the same tag.
    Write { frame: Message, tag: W },
    /// Deliver the message to the app.
    Deliver(Message),
    /// Give the result of a send to the app.
    CompleteSend { id: SendId, result: SendResult },
    /// Start `timer`, or restart it if it runs. Report it as [`CryptoEvent::TimerFired`] once
    /// `after` has passed.
    StartTimer { timer: T, after: Duration },
    /// Stop `timer`. It does not fire.
    CancelTimer(T),
}
