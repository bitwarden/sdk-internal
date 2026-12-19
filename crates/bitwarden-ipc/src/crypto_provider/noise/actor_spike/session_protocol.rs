//! The seam between the per-peer task and the session's encryption scheme.
//!
//! ```text
//!   per-peer task ──► SessionProtocol ──┬──► PlaintextSession
//!                                       └──► PeerSession (Noise) ──► NoiseHandshakeCrypto
//!                                                                     (real or fake)
//! ```

/// Identifies one send from the app. The per-peer task completes the send with the same id.
pub(crate) type SendId = u8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SendError {
    /// The session could not be set up before its timer fired.
    Timeout,
    /// The backend write failed.
    WriteFailed,
    /// The session that this send waited for was reset before the send went out.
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

/// One peer's session, as the per-peer task sees it: messages in, messages out.
///
/// This is the point where the IPC framework plugs in an encryption scheme. The per-peer task
/// depends only on this trait, and knows nothing about handshakes or keys. An implementation is
/// a synchronous state machine: [`handle`](Self::handle) applies one event and returns the actions
/// for the task to perform, in order.
pub(crate) trait SessionProtocol {
    /// Given with a write, and handed back with its result, so that the session knows which write
    /// completed.
    type WriteTag;
    /// Given when the session starts its timer, and handed back when the timer fires, so that the
    /// session can tell a stale timer from the current one.
    type TimerTag;

    /// The largest payload that one send carries. The client splits larger payloads into
    /// fragments of at most this size.
    fn max_payload_len(&self) -> usize;

    fn handle(
        &mut self,
        event: ProtocolEvent<Self::WriteTag, Self::TimerTag>,
    ) -> Vec<ProtocolAction<Self::WriteTag, Self::TimerTag>>;
}

/// Something that happened to the session.
pub(crate) enum ProtocolEvent<W, T> {
    /// The app sends `message` to the peer.
    Send { id: SendId, message: Message },
    /// A frame from the peer: its raw bytes and topic, as the backend received them.
    Received(Message),
    /// The session's timer fired.
    TimerFired(T),
    /// A write that the session asked for completed.
    WriteCompleted { tag: W, ok: bool },
    /// The client stops. Sends that wait fail.
    Stop,
}

/// Something the per-peer task must do for the session.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProtocolAction<W, T> {
    /// Write the frame to the backend, after all earlier writes, and report the result as
    /// [`ProtocolEvent::WriteCompleted`] with the same tag.
    Write {
        frame: Message,
        tag: W,
    },
    /// Deliver the message to the app.
    Deliver(Message),
    /// Give the result of a send to the app.
    CompleteSend {
        id: SendId,
        result: SendResult,
    },
    /// Start the session's timer. It replaces a timer that runs. When it fires, report it as
    /// [`ProtocolEvent::TimerFired`] with the same tag.
    StartTimer(T),
    CancelTimer,
}
