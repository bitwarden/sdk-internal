//! One peer's Noise session as a synchronous state machine.
//!
//! [`PeerSession::handle`] applies one [`Event`] and returns the [`Action`]s that the
//! [peer task](super::peer_task) must perform, in order. The session has no locks, channels,
//! timers, or futures. A pending handshake, the sends that wait for it, and the transport frames
//! that arrive during it are all data in [`SessionState`].
//!
//! # States
//!
//! ```text
//!            app sends               HandshakeFinish verifies
//!   Idle ─────────────► Initiating ───────────────────────────► Established
//!                           │                                       ▲
//!                           │ peer's HandshakeStart wins            │ write of this peer's
//!                           │ the tie-break                         │ HandshakeFinish succeeds
//!                           ▼                                       │
//!                       Responding ─────────────────────────────────┘
//!                           ▲
//!   Idle, Responding, ──────┘ peer's HandshakeStart
//!   Established
//!
//!   Back to Idle:
//!     Initiating               write of this peer's HandshakeStart fails
//!     Responding               write of this peer's HandshakeFinish fails
//!     Responding, Established  CryptoInvalidated, a HandshakeFinish this peer cannot read,
//!                              or a transport frame that does not decrypt
//! ```
//!
//! In `Initiating`, the handshake timer limits how long the app's sends wait. When it fires, the
//! waiting sends fail, but the handshake goes on: a HandshakeFinish that arrives later still
//! establishes the session.

use std::collections::VecDeque;

use super::{
    super::{NOISE_MAX_MESSAGE_LEN, NOISE_TAG_LEN},
    noise_crypto::{DecryptError, NoiseHandshakeCrypto, SnowCrypto, from_wire, to_wire},
    session_protocol::{
        Message, ProtocolAction, ProtocolEvent, SendError, SendId, SessionProtocol,
    },
};

/// Numbers the handshakes that this peer started or answered, starting at 1.
///
/// The handshake timer and the writes of handshake frames carry the number of their handshake. A
/// timer or a write result with an older number belongs to a handshake that was replaced, and the
/// session ignores it.
pub(crate) type HandshakeNumber = u8;

/// Sends that wait for the session's keys, oldest first. The fields of [`SessionState`] spell
/// the type out, because `derive` adds trait bounds only for associated types that it sees.
pub(crate) type WaitingSends<C> = VecDeque<(SendId, <C as NoiseHandshakeCrypto>::Plaintext)>;

/// A frame on the wire. It maps one to one to the wire `Frame` of the crypto provider (see
/// [`to_wire`](super::noise_crypto::to_wire)).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Frame<C: NoiseHandshakeCrypto> {
    HandshakeStart(C::StartMessage),
    HandshakeFinish(C::FinishMessage),
    Transport(C::Ciphertext),
    /// Tells the peer that this peer has no session that matches the peer's frame.
    CryptoInvalidated,
}

/// Why the session asked for a write. The peer task reports the result of the write with the
/// same value, so that the session knows which send or handshake the result belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum WritePurpose {
    /// The transport frame of a send from the app. The result of the write is the result of the
    /// send.
    Send(SendId),
    /// This peer's HandshakeStart, as initiator.
    HandshakeStart(HandshakeNumber),
    /// This peer's HandshakeFinish, as responder.
    HandshakeFinish(HandshakeNumber),
    /// A CryptoInvalidated. The session ignores the result.
    CryptoInvalidated,
}

/// Something that happened to the session.
pub(crate) enum Event<C: NoiseHandshakeCrypto> {
    /// The app sends `plaintext` to the peer.
    Send { id: SendId, plaintext: C::Plaintext },
    /// A frame from the peer.
    Received(Frame<C>),
    /// The handshake timer that was started for this handshake fired.
    HandshakeTimerFired(HandshakeNumber),
    /// A write that the session asked for completed.
    WriteCompleted { purpose: WritePurpose, ok: bool },
    /// The client stops. Waiting sends fail. The session itself stays: if a pending handshake were
    /// dropped, its HandshakeStart could still be in flight, and the peer's answer would then
    /// reach a session with other keys.
    Stop,
}

/// Something the peer task must do for the session.
///
/// Not `Debug` or `Eq`: a derive cannot bound `Frame<C>`, which needs the crypto's associated
/// types to implement the traits.
pub(crate) enum Action<C: NoiseHandshakeCrypto> {
    /// Write the frame to the backend, after all earlier writes, and report the result as
    /// [`Event::WriteCompleted`] with the same purpose.
    Write {
        frame: Frame<C>,
        purpose: WritePurpose,
    },
    /// Deliver the payload to the app.
    Deliver(C::Plaintext),
    /// Give the result of a send to the app.
    CompleteSend {
        id: SendId,
        result: Result<(), SendError>,
    },
    /// Start the handshake timer for this handshake. It replaces a timer that runs.
    StartHandshakeTimer(HandshakeNumber),
    CancelHandshakeTimer,
}

/// The state of the session. See the module doc for the transitions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum SessionState<C: NoiseHandshakeCrypto> {
    /// No keys and no handshake.
    Idle,
    /// This peer sent a HandshakeStart and waits for the HandshakeFinish.
    Initiating {
        initiator: C::Initiator,
        /// The HandshakeStart this peer sent. It is compared with the peer's HandshakeStart when
        /// both peers start a handshake at the same time.
        my_start: C::StartMessage,
        waiting_sends: VecDeque<(SendId, C::Plaintext)>,
        /// Transport frames from the peer that arrived during the handshake, oldest first. They
        /// are decrypted with the new keys once the handshake ends.
        buffered_frames: VecDeque<C::Ciphertext>,
    },
    /// This peer answered the peer's HandshakeStart and has keys. The write of the
    /// HandshakeFinish has not completed, so sends wait: if the write fails, the peer never gets
    /// these keys.
    Responding {
        transport: C::Transport,
        waiting_sends: VecDeque<(SendId, C::Plaintext)>,
    },
    /// Both peers have the same keys.
    Established { transport: C::Transport },
}

/// One peer's session: the crypto, the state, and the number of the latest handshake.
pub(crate) struct PeerSession<C: NoiseHandshakeCrypto> {
    pub(crate) crypto: C,
    pub(crate) state: SessionState<C>,
    /// The number of the latest handshake this peer started or answered. 0 before the first one.
    pub(crate) handshake_number: HandshakeNumber,
}

// The trait impls below are written by hand. `derive` would bound only `C`, and `C: Clone` does
// not make `SessionState<C>: Clone`: that needs the crypto's associated types to be `Clone`.
impl<C> Clone for PeerSession<C>
where
    C: NoiseHandshakeCrypto + Clone,
    SessionState<C>: Clone,
{
    fn clone(&self) -> Self {
        Self {
            crypto: self.crypto.clone(),
            state: self.state.clone(),
            handshake_number: self.handshake_number,
        }
    }
}

impl<C> std::fmt::Debug for PeerSession<C>
where
    C: NoiseHandshakeCrypto + std::fmt::Debug,
    SessionState<C>: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSession")
            .field("crypto", &self.crypto)
            .field("state", &self.state)
            .field("handshake_number", &self.handshake_number)
            .finish()
    }
}

impl<C> PartialEq for PeerSession<C>
where
    C: NoiseHandshakeCrypto + PartialEq,
    SessionState<C>: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.crypto == other.crypto
            && self.state == other.state
            && self.handshake_number == other.handshake_number
    }
}

impl<C> Eq for PeerSession<C>
where
    C: NoiseHandshakeCrypto + Eq,
    SessionState<C>: Eq,
{
}

impl<C> std::hash::Hash for PeerSession<C>
where
    C: NoiseHandshakeCrypto + std::hash::Hash,
    SessionState<C>: std::hash::Hash,
{
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.crypto.hash(state);
        self.state.hash(state);
        self.handshake_number.hash(state);
    }
}

impl<C: NoiseHandshakeCrypto + Default> Default for PeerSession<C> {
    fn default() -> Self {
        Self::new(C::default())
    }
}

impl<C: NoiseHandshakeCrypto> PeerSession<C> {
    pub(crate) fn new(crypto: C) -> Self {
        Self {
            crypto,
            state: SessionState::Idle,
            handshake_number: 0,
        }
    }

    /// Applies `event` and returns what the peer task must do, in order.
    pub(crate) fn handle(&mut self, event: Event<C>) -> Vec<Action<C>> {
        let mut actions = Vec::new();
        // The handlers take the state by value and return the next state, so that they can move
        // the keys and queues of the old state into the new one.
        let state = std::mem::replace(&mut self.state, SessionState::Idle);
        self.state = match event {
            Event::Send { id, plaintext } => self.on_send(state, id, plaintext, &mut actions),
            Event::Received(Frame::HandshakeStart(start)) => {
                self.on_handshake_start(state, start, &mut actions)
            }
            Event::Received(Frame::HandshakeFinish(finish)) => {
                self.on_handshake_finish(state, finish, &mut actions)
            }
            Event::Received(Frame::Transport(ciphertext)) => {
                self.on_transport_frame(state, ciphertext, &mut actions)
            }
            Event::Received(Frame::CryptoInvalidated) => on_crypto_invalidated(state, &mut actions),
            Event::HandshakeTimerFired(number) => {
                self.on_handshake_timer(state, number, &mut actions)
            }
            Event::WriteCompleted { purpose, ok } => {
                self.on_write_completed(state, purpose, ok, &mut actions)
            }
            Event::Stop => on_stop(state, &mut actions),
        };
        actions
    }

    /// The app sends a payload. Without a session, this starts a handshake. During a handshake,
    /// the send waits for the keys.
    fn on_send(
        &mut self,
        mut state: SessionState<C>,
        id: SendId,
        plaintext: C::Plaintext,
        actions: &mut Vec<Action<C>>,
    ) -> SessionState<C> {
        match &mut state {
            SessionState::Idle => return self.start_handshake(id, plaintext, actions),
            SessionState::Initiating { waiting_sends, .. } => {
                // An empty queue means that the timer fired for the earlier sends. Start it again,
                // so that this send also waits for one timeout at most.
                if waiting_sends.is_empty() {
                    actions.push(Action::StartHandshakeTimer(self.handshake_number));
                }
                waiting_sends.push_back((id, plaintext));
            }
            SessionState::Responding { waiting_sends, .. } => {
                waiting_sends.push_back((id, plaintext));
            }
            SessionState::Established { transport } => {
                self.encrypt_and_write(transport, id, plaintext, actions);
            }
        }
        state
    }

    /// The peer starts a handshake. This replaces any session this peer has, except when this
    /// peer started a handshake at the same time and wins the tie-break.
    fn on_handshake_start(
        &mut self,
        state: SessionState<C>,
        start: C::StartMessage,
        actions: &mut Vec<Action<C>>,
    ) -> SessionState<C> {
        match state {
            SessionState::Initiating {
                initiator,
                my_start,
                waiting_sends,
                buffered_frames,
            } => {
                // Both peers started a handshake at the same time. Both compare the two
                // HandshakeStarts the same way, so exactly one of them answers: the peer whose own
                // HandshakeStart has the higher key. Equal keys would mean equal ephemeral keys,
                // which does not happen.
                let i_answer = C::tie_break_key(&my_start) > C::tie_break_key(&start);
                if i_answer && let Some(mut transport) = self.respond(&start, actions) {
                    actions.push(Action::CancelHandshakeTimer);
                    self.decrypt_buffered_frames(&mut transport, buffered_frames, actions);
                    return SessionState::Responding {
                        transport,
                        waiting_sends,
                    };
                }
                // This peer stays initiator and waits for the peer's answer to its own
                // HandshakeStart.
                SessionState::Initiating {
                    initiator,
                    my_start,
                    waiting_sends,
                    buffered_frames,
                }
            }
            state => {
                let Some(transport) = self.respond(&start, actions) else {
                    // A malformed HandshakeStart changes nothing.
                    return state;
                };
                // Sends that waited for an unconfirmed session wait for the new one.
                let waiting_sends = match state {
                    SessionState::Responding { waiting_sends, .. } => waiting_sends,
                    _ => VecDeque::new(),
                };
                SessionState::Responding {
                    transport,
                    waiting_sends,
                }
            }
        }
    }

    /// The peer answers a handshake. If it answers this peer's pending handshake, the session is
    /// established and the waiting sends go out.
    fn on_handshake_finish(
        &mut self,
        state: SessionState<C>,
        finish: C::FinishMessage,
        actions: &mut Vec<Action<C>>,
    ) -> SessionState<C> {
        match state {
            SessionState::Initiating {
                initiator,
                my_start,
                waiting_sends,
                buffered_frames,
            } => match self.crypto.read_finish(initiator, &finish) {
                Ok(mut transport) => {
                    actions.push(Action::CancelHandshakeTimer);
                    for (id, plaintext) in waiting_sends {
                        self.encrypt_and_write(&mut transport, id, plaintext, actions);
                    }
                    self.decrypt_buffered_frames(&mut transport, buffered_frames, actions);
                    SessionState::Established { transport }
                }
                // The HandshakeFinish answers an earlier handshake of this peer. Keep waiting for
                // the answer to the current one.
                Err(initiator) => SessionState::Initiating {
                    initiator,
                    my_start,
                    waiting_sends,
                    buffered_frames,
                },
            },
            // This peer has no handshake that the HandshakeFinish answers. The peer is now
            // Established with keys that this peer does not have, so both sides reset.
            state => {
                send_crypto_invalidated(actions);
                reset(state, actions)
            }
        }
    }

    /// The peer sends an encrypted payload.
    fn on_transport_frame(
        &mut self,
        state: SessionState<C>,
        ciphertext: C::Ciphertext,
        actions: &mut Vec<Action<C>>,
    ) -> SessionState<C> {
        match state {
            // No keys to decrypt it with. Tell the peer that its session is gone.
            SessionState::Idle => {
                send_crypto_invalidated(actions);
                SessionState::Idle
            }
            // The peer may already have the keys of this handshake. Keep the frame until this
            // peer has them too.
            SessionState::Initiating {
                initiator,
                my_start,
                waiting_sends,
                mut buffered_frames,
            } => {
                buffered_frames.push_back(ciphertext);
                SessionState::Initiating {
                    initiator,
                    my_start,
                    waiting_sends,
                    buffered_frames,
                }
            }
            SessionState::Responding {
                mut transport,
                waiting_sends,
            } => {
                let keys_match = self.decrypt_and_deliver(&mut transport, &ciphertext, actions);
                let state = SessionState::Responding {
                    transport,
                    waiting_sends,
                };
                reset_unless(keys_match, state, actions)
            }
            SessionState::Established { mut transport } => {
                let keys_match = self.decrypt_and_deliver(&mut transport, &ciphertext, actions);
                reset_unless(keys_match, SessionState::Established { transport }, actions)
            }
        }
    }

    /// The handshake timer fired. The sends that wait for the handshake fail, but the handshake
    /// stays: the peer may already have the keys.
    fn on_handshake_timer(
        &self,
        mut state: SessionState<C>,
        number: HandshakeNumber,
        actions: &mut Vec<Action<C>>,
    ) -> SessionState<C> {
        // A timer of an earlier handshake is stale.
        if let SessionState::Initiating { waiting_sends, .. } = &mut state
            && number == self.handshake_number
        {
            fail_all(std::mem::take(waiting_sends), SendError::Timeout, actions);
        }
        state
    }

    /// A write that the session asked for completed.
    fn on_write_completed(
        &mut self,
        state: SessionState<C>,
        purpose: WritePurpose,
        ok: bool,
        actions: &mut Vec<Action<C>>,
    ) -> SessionState<C> {
        let current = self.handshake_number;
        match (purpose, state) {
            (WritePurpose::Send(id), state) => {
                let result = if ok {
                    Ok(())
                } else {
                    Err(SendError::WriteFailed)
                };
                actions.push(Action::CompleteSend { id, result });
                state
            }
            // The peer never got the HandshakeStart, so no HandshakeFinish will come.
            (
                WritePurpose::HandshakeStart(number),
                SessionState::Initiating { waiting_sends, .. },
            ) if number == current && !ok => {
                actions.push(Action::CancelHandshakeTimer);
                fail_all(waiting_sends, SendError::WriteFailed, actions);
                SessionState::Idle
            }
            (
                WritePurpose::HandshakeFinish(number),
                SessionState::Responding {
                    mut transport,
                    waiting_sends,
                },
            ) if number == current => {
                if ok {
                    // The peer has the keys, or will have them before it reads the frames that
                    // follow, so the waiting sends go out.
                    for (id, plaintext) in waiting_sends {
                        self.encrypt_and_write(&mut transport, id, plaintext, actions);
                    }
                    SessionState::Established { transport }
                } else {
                    // The peer never got the keys.
                    fail_all(waiting_sends, SendError::WriteFailed, actions);
                    SessionState::Idle
                }
            }
            // A successful HandshakeStart write changes nothing: the session waits for the
            // HandshakeFinish. A result for an earlier handshake is stale.
            (_, state) => state,
        }
    }

    /// Starts a handshake as initiator, for the first send of the app.
    fn start_handshake(
        &mut self,
        id: SendId,
        plaintext: C::Plaintext,
        actions: &mut Vec<Action<C>>,
    ) -> SessionState<C> {
        self.handshake_number += 1;
        let (initiator, start) = self.crypto.start_handshake();
        actions.push(Action::Write {
            frame: Frame::HandshakeStart(start.clone()),
            purpose: WritePurpose::HandshakeStart(self.handshake_number),
        });
        actions.push(Action::StartHandshakeTimer(self.handshake_number));
        SessionState::Initiating {
            initiator,
            my_start: start,
            waiting_sends: VecDeque::from([(id, plaintext)]),
            buffered_frames: VecDeque::new(),
        }
    }

    /// Answers the peer's HandshakeStart as responder: writes the HandshakeFinish and returns the
    /// new keys. Returns `None`, with no actions, if the HandshakeStart is malformed.
    fn respond(
        &mut self,
        start: &C::StartMessage,
        actions: &mut Vec<Action<C>>,
    ) -> Option<C::Transport> {
        let (transport, finish) = self.crypto.respond(start)?;
        self.handshake_number += 1;
        actions.push(Action::Write {
            frame: Frame::HandshakeFinish(finish),
            purpose: WritePurpose::HandshakeFinish(self.handshake_number),
        });
        Some(transport)
    }

    fn encrypt_and_write(
        &mut self,
        transport: &mut C::Transport,
        id: SendId,
        plaintext: C::Plaintext,
        actions: &mut Vec<Action<C>>,
    ) {
        let ciphertext = self.crypto.encrypt(transport, plaintext);
        actions.push(Action::Write {
            frame: Frame::Transport(ciphertext),
            purpose: WritePurpose::Send(id),
        });
    }

    /// Decrypts a transport frame and delivers its payload. Returns `false` if the frame does not
    /// verify with these keys.
    fn decrypt_and_deliver(
        &mut self,
        transport: &mut C::Transport,
        ciphertext: &C::Ciphertext,
        actions: &mut Vec<Action<C>>,
    ) -> bool {
        match self.crypto.decrypt(transport, ciphertext) {
            Ok(plaintext) => {
                actions.push(Action::Deliver(plaintext));
                true
            }
            // A replayed frame is dropped. It says nothing about the keys.
            Err(DecryptError::Replay) => true,
            Err(DecryptError::Invalid) => false,
        }
    }

    /// Decrypts the transport frames that arrived during the handshake, with the new keys. A
    /// frame that does not decrypt was encrypted for an earlier session of the peer. It is dropped
    /// and does not reset the new session.
    fn decrypt_buffered_frames(
        &mut self,
        transport: &mut C::Transport,
        buffered_frames: VecDeque<C::Ciphertext>,
        actions: &mut Vec<Action<C>>,
    ) {
        for ciphertext in buffered_frames {
            if let Ok(plaintext) = self.crypto.decrypt(transport, &ciphertext) {
                actions.push(Action::Deliver(plaintext));
            }
        }
    }
}

/// The peer reset its session. This peer resets too, except during its own handshake: the
/// HandshakeStart it sent already replaces the peer's session.
fn on_crypto_invalidated<C: NoiseHandshakeCrypto>(
    state: SessionState<C>,
    actions: &mut Vec<Action<C>>,
) -> SessionState<C> {
    match state {
        state @ SessionState::Initiating { .. } => state,
        state => reset(state, actions),
    }
}

/// The client stops. The sends that wait fail; the session stays (see [`Event::Stop`]).
fn on_stop<C: NoiseHandshakeCrypto>(
    mut state: SessionState<C>,
    actions: &mut Vec<Action<C>>,
) -> SessionState<C> {
    match &mut state {
        SessionState::Initiating { waiting_sends, .. } => {
            actions.push(Action::CancelHandshakeTimer);
            fail_all(std::mem::take(waiting_sends), SendError::Stopped, actions);
        }
        SessionState::Responding { waiting_sends, .. } => {
            fail_all(std::mem::take(waiting_sends), SendError::Stopped, actions);
        }
        SessionState::Idle | SessionState::Established { .. } => {}
    }
    state
}

/// Keeps `state` if the peer's frame decrypted. If not, the peer encrypts with keys that this
/// peer does not have: this peer tells the peer and resets, and the peer then resets too.
fn reset_unless<C: NoiseHandshakeCrypto>(
    keys_match: bool,
    state: SessionState<C>,
    actions: &mut Vec<Action<C>>,
) -> SessionState<C> {
    if keys_match {
        return state;
    }
    send_crypto_invalidated(actions);
    reset(state, actions)
}

/// Drops the session. The sends that wait for it fail.
fn reset<C: NoiseHandshakeCrypto>(
    state: SessionState<C>,
    actions: &mut Vec<Action<C>>,
) -> SessionState<C> {
    match state {
        SessionState::Initiating { waiting_sends, .. }
        | SessionState::Responding { waiting_sends, .. } => {
            actions.push(Action::CancelHandshakeTimer);
            fail_all(waiting_sends, SendError::Reset, actions);
        }
        SessionState::Idle | SessionState::Established { .. } => {}
    }
    SessionState::Idle
}

fn fail_all<C: NoiseHandshakeCrypto>(
    waiting_sends: WaitingSends<C>,
    error: SendError,
    actions: &mut Vec<Action<C>>,
) {
    for (id, _) in waiting_sends {
        actions.push(Action::CompleteSend {
            id,
            result: Err(error),
        });
    }
}

fn send_crypto_invalidated<C: NoiseHandshakeCrypto>(actions: &mut Vec<Action<C>>) {
    actions.push(Action::Write {
        frame: Frame::CryptoInvalidated,
        purpose: WritePurpose::CryptoInvalidated,
    });
}

/// How a Noise session's frames and payloads look on the wire. The session protocol below works
/// for every crypto that has one.
pub(crate) trait NoiseFrameEncoding: NoiseHandshakeCrypto {
    /// The largest payload that one send carries.
    const MAX_PAYLOAD_LEN: usize;
    fn encode(frame: Frame<Self>) -> Message
    where
        Self: Sized;
    /// Returns `None` if the bytes are not a frame.
    fn decode(message: &Message) -> Option<Frame<Self>>
    where
        Self: Sized;
    fn plaintext(message: Message) -> Self::Plaintext;
    fn message(plaintext: Self::Plaintext) -> Message;
}

impl NoiseFrameEncoding for SnowCrypto {
    /// The largest Noise message, less its authentication tag, as for the crypto provider.
    const MAX_PAYLOAD_LEN: usize = NOISE_MAX_MESSAGE_LEN - NOISE_TAG_LEN;

    fn encode(frame: Frame<Self>) -> Message {
        to_wire(frame)
    }

    fn decode(message: &Message) -> Option<Frame<Self>> {
        from_wire(message)
    }

    fn plaintext(message: Message) -> Message {
        message
    }

    fn message(plaintext: Message) -> Message {
        plaintext
    }
}

/// The Noise session as the client drives it.
impl<C: NoiseFrameEncoding> SessionProtocol for PeerSession<C> {
    type WriteTag = WritePurpose;
    type TimerTag = HandshakeNumber;

    fn max_payload_len(&self) -> usize {
        C::MAX_PAYLOAD_LEN
    }

    fn handle(
        &mut self,
        event: ProtocolEvent<WritePurpose, HandshakeNumber>,
    ) -> Vec<ProtocolAction<WritePurpose, HandshakeNumber>> {
        let event = match event {
            ProtocolEvent::Send { id, message } => Event::Send {
                id,
                plaintext: C::plaintext(message),
            },
            ProtocolEvent::Received(message) => match C::decode(&message) {
                Some(frame) => Event::Received(frame),
                // Bytes that do not decode are not a frame of this protocol.
                None => return Vec::new(),
            },
            ProtocolEvent::TimerFired(handshake) => Event::HandshakeTimerFired(handshake),
            ProtocolEvent::WriteCompleted { tag, ok } => Event::WriteCompleted { purpose: tag, ok },
            ProtocolEvent::Stop => Event::Stop,
        };
        PeerSession::handle(self, event)
            .into_iter()
            .map(|action| match action {
                Action::Write { frame, purpose } => ProtocolAction::Write {
                    frame: C::encode(frame),
                    tag: purpose,
                },
                Action::Deliver(plaintext) => ProtocolAction::Deliver(C::message(plaintext)),
                Action::CompleteSend { id, result } => ProtocolAction::CompleteSend { id, result },
                Action::StartHandshakeTimer(handshake) => ProtocolAction::StartTimer(handshake),
                Action::CancelHandshakeTimer => ProtocolAction::CancelTimer,
            })
            .collect()
    }
}
