//! [`NoiseCryptoProvider`]: the Noise NN encryption of one peer, as a synchronous state machine.
//!
//! [`NoiseCryptoProvider::handle`] applies one [`NoiseEvent`] and returns the [`NoiseAction`]s
//! to perform, in order. The framework's [`CryptoProvider`] impl below turns the client's events
//! into Noise events and the Noise actions into the client's actions. The provider has no locks,
//! channels, timers, or futures. A pending handshake, the sends that wait for it, and the transport
//! frames that arrive during it are all data in [`NoiseSessionState`].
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
//!
//! # Files
//!
//! - `state.rs`: the state, the events and actions, and the frames.
//! - `send.rs`: a send from the app.
//! - `handshake.rs`: the handshake, its tie-break, and its timer.
//! - `transport.rs`: encrypting and decrypting transport frames.
//! - `writes.rs`: the results of writes.
//! - `reset.rs`: dropping the keys, and failing the sends that wait.
//! - `handshake_crypto.rs`: the crypto the provider needs, behind a Noise-internal trait.
//! - `snow_crypto.rs`: the real keys.

mod handshake;
pub(crate) mod handshake_crypto;
mod reset;
mod send;
pub(crate) mod snow_crypto;
mod state;
mod transport;
mod writes;

use std::time::Duration;

use handshake_crypto::{NoiseFrameEncoding, NoiseHandshakeCrypto};
use reset::{on_crypto_invalidated, on_stop};
pub(crate) use state::{
    HandshakeNumber, NoiseAction, NoiseCryptoProvider, NoiseEvent, NoiseFrame, NoiseSessionState,
    WritePurpose,
};

use crate::actor_spike::traits::crypto_provider::{CryptoAction, CryptoEvent, CryptoProvider};

/// How long sends wait for the peer's HandshakeFinish.
const HANDSHAKE_FINISH_TIMEOUT: Duration = Duration::from_secs(1);

impl<Keys: NoiseHandshakeCrypto> NoiseCryptoProvider<Keys> {
    pub(crate) fn new(keys: Keys) -> Self {
        Self {
            keys,
            state: NoiseSessionState::Idle,
            handshake_number: 0,
        }
    }

    /// Applies `event` and returns what must be done, in order. Each kind of event has its own
    /// file.
    pub(crate) fn handle(&mut self, event: NoiseEvent<Keys>) -> Vec<NoiseAction<Keys>> {
        let mut actions = Vec::new();
        // The handlers take the state by value and return the next state, so that they can move
        // the keys and queues of the old state into the new one.
        let state = std::mem::replace(&mut self.state, NoiseSessionState::Idle);
        self.state = match event {
            NoiseEvent::Send { id, plaintext } => self.on_send(state, id, plaintext, &mut actions),
            NoiseEvent::Received(NoiseFrame::HandshakeStart(start)) => {
                self.on_handshake_start(state, start, &mut actions)
            }
            NoiseEvent::Received(NoiseFrame::HandshakeFinish(finish)) => {
                self.on_handshake_finish(state, finish, &mut actions)
            }
            NoiseEvent::Received(NoiseFrame::Transport(ciphertext)) => {
                self.on_transport_frame(state, ciphertext, &mut actions)
            }
            NoiseEvent::Received(NoiseFrame::CryptoInvalidated) => {
                on_crypto_invalidated(state, &mut actions)
            }
            NoiseEvent::HandshakeTimerFired(number) => {
                self.on_handshake_timer(state, number, &mut actions)
            }
            NoiseEvent::WriteCompleted { purpose, ok } => {
                self.on_write_completed(state, purpose, ok, &mut actions)
            }
            NoiseEvent::Stop => on_stop(state, &mut actions),
        };
        actions
    }
}

/// The timers of [`NoiseCryptoProvider`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum NoiseTimer {
    /// Limits how long the app's sends wait for the peer's HandshakeFinish.
    HandshakeFinish,
}

/// The framework's view of the Noise provider. It decodes frames with the handshake crypto's
/// encoding, and maps the handshake timer to [`NoiseTimer::HandshakeFinish`].
impl<Keys: NoiseFrameEncoding> CryptoProvider for NoiseCryptoProvider<Keys> {
    type WriteTag = WritePurpose;
    type Timer = NoiseTimer;

    fn max_payload_len(&self) -> usize {
        Keys::MAX_PAYLOAD_LEN
    }

    fn handle(
        &mut self,
        event: CryptoEvent<WritePurpose, NoiseTimer>,
    ) -> Vec<CryptoAction<WritePurpose, NoiseTimer>> {
        let event = match event {
            CryptoEvent::Send { id, message } => NoiseEvent::Send {
                id,
                plaintext: Keys::plaintext(message),
            },
            CryptoEvent::Received(message) => match Keys::decode(&message) {
                Some(frame) => NoiseEvent::Received(frame),
                // Bytes that do not decode are not a Noise frame.
                None => return Vec::new(),
            },
            // The client passes on only a timer that was not cancelled or restarted since it
            // started, and the provider starts the timer again for every new handshake, so the
            // timer belongs to the current handshake.
            CryptoEvent::TimerFired(NoiseTimer::HandshakeFinish) => {
                NoiseEvent::HandshakeTimerFired(self.handshake_number)
            }
            CryptoEvent::WriteCompleted { tag, ok } => {
                NoiseEvent::WriteCompleted { purpose: tag, ok }
            }
            CryptoEvent::Stop => NoiseEvent::Stop,
        };
        NoiseCryptoProvider::handle(self, event)
            .into_iter()
            .map(|action| match action {
                NoiseAction::Write { frame, purpose } => CryptoAction::Write {
                    frame: Keys::encode(frame),
                    tag: purpose,
                },
                NoiseAction::Deliver(plaintext) => CryptoAction::Deliver(Keys::message(plaintext)),
                NoiseAction::CompleteSend { id, result } => {
                    CryptoAction::CompleteSend { id, result }
                }
                NoiseAction::StartHandshakeTimer(_) => CryptoAction::StartTimer {
                    timer: NoiseTimer::HandshakeFinish,
                    after: HANDSHAKE_FINISH_TIMEOUT,
                },
                NoiseAction::CancelHandshakeTimer => {
                    CryptoAction::CancelTimer(NoiseTimer::HandshakeFinish)
                }
            })
            .collect()
    }
}
