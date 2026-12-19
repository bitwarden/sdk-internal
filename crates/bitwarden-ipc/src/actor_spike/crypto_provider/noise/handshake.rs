//! The handshake: starting one as initiator, answering one as responder, the tie-break when
//! both peers start one at once, the HandshakeFinish, and the handshake timer.

use std::collections::VecDeque;

use super::{handshake_crypto::NoiseHandshakeCrypto, reset::*, state::*};
use crate::actor_spike::traits::crypto_provider::{SendError, SendId};

impl<Keys: NoiseHandshakeCrypto> NoiseCryptoProvider<Keys> {
    /// The peer starts a handshake. This replaces any session this peer has, except when this
    /// peer started a handshake at the same time and wins the tie-break.
    pub(super) fn on_handshake_start(
        &mut self,
        state: NoiseSessionState<Keys>,
        start: Keys::StartMessage,
        actions: &mut Vec<NoiseAction<Keys>>,
    ) -> NoiseSessionState<Keys> {
        match state {
            NoiseSessionState::Initiating {
                initiator,
                my_start,
                waiting_sends,
                buffered_frames,
            } => {
                // Both peers started a handshake at the same time. Both compare the two
                // HandshakeStarts the same way, so exactly one of them answers: the peer whose own
                // HandshakeStart has the higher key. Equal keys would mean equal ephemeral keys,
                // which does not happen.
                let i_answer = Keys::tie_break_key(&my_start) > Keys::tie_break_key(&start);
                if i_answer && let Some(mut transport) = self.respond(&start, actions) {
                    actions.push(NoiseAction::CancelHandshakeTimer);
                    self.decrypt_buffered_frames(&mut transport, buffered_frames, actions);
                    return NoiseSessionState::Responding {
                        transport,
                        waiting_sends,
                    };
                }
                // This peer stays initiator and waits for the peer's answer to its own
                // HandshakeStart.
                NoiseSessionState::Initiating {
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
                    NoiseSessionState::Responding { waiting_sends, .. } => waiting_sends,
                    _ => VecDeque::new(),
                };
                NoiseSessionState::Responding {
                    transport,
                    waiting_sends,
                }
            }
        }
    }

    /// The peer answers a handshake. If it answers this peer's pending handshake, the session is
    /// established and the waiting sends go out.
    pub(super) fn on_handshake_finish(
        &mut self,
        state: NoiseSessionState<Keys>,
        finish: Keys::FinishMessage,
        actions: &mut Vec<NoiseAction<Keys>>,
    ) -> NoiseSessionState<Keys> {
        match state {
            NoiseSessionState::Initiating {
                initiator,
                my_start,
                waiting_sends,
                buffered_frames,
            } => match self.keys.read_finish(initiator, &finish) {
                Ok(mut transport) => {
                    actions.push(NoiseAction::CancelHandshakeTimer);
                    for (id, plaintext) in waiting_sends {
                        self.encrypt_and_write(&mut transport, id, plaintext, actions);
                    }
                    self.decrypt_buffered_frames(&mut transport, buffered_frames, actions);
                    NoiseSessionState::Established { transport }
                }
                // The HandshakeFinish answers an earlier handshake of this peer. Keep waiting for
                // the answer to the current one.
                Err(initiator) => NoiseSessionState::Initiating {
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

    /// The handshake timer fired. The sends that wait for the handshake fail, but the handshake
    /// stays: the peer may already have the keys.
    pub(super) fn on_handshake_timer(
        &self,
        mut state: NoiseSessionState<Keys>,
        number: HandshakeNumber,
        actions: &mut Vec<NoiseAction<Keys>>,
    ) -> NoiseSessionState<Keys> {
        // A timer of an earlier handshake is stale.
        if let NoiseSessionState::Initiating { waiting_sends, .. } = &mut state
            && number == self.handshake_number
        {
            fail_all(std::mem::take(waiting_sends), SendError::Timeout, actions);
        }
        state
    }

    /// Starts a handshake as initiator, for the first send of the app.
    pub(super) fn start_handshake(
        &mut self,
        id: SendId,
        plaintext: Keys::Plaintext,
        actions: &mut Vec<NoiseAction<Keys>>,
    ) -> NoiseSessionState<Keys> {
        self.handshake_number += 1;
        let (initiator, start) = self.keys.start_handshake();
        actions.push(NoiseAction::Write {
            frame: NoiseFrame::HandshakeStart(start.clone()),
            purpose: WritePurpose::HandshakeStart(self.handshake_number),
        });
        actions.push(NoiseAction::StartHandshakeTimer(self.handshake_number));
        NoiseSessionState::Initiating {
            initiator,
            my_start: start,
            waiting_sends: VecDeque::from([(id, plaintext)]),
            buffered_frames: VecDeque::new(),
        }
    }

    /// Answers the peer's HandshakeStart as responder: writes the HandshakeFinish and returns the
    /// new keys. Returns `None`, with no actions, if the HandshakeStart is malformed.
    pub(super) fn respond(
        &mut self,
        start: &Keys::StartMessage,
        actions: &mut Vec<NoiseAction<Keys>>,
    ) -> Option<Keys::Transport> {
        let (transport, finish) = self.keys.respond(start)?;
        self.handshake_number += 1;
        actions.push(NoiseAction::Write {
            frame: NoiseFrame::HandshakeFinish(finish),
            purpose: WritePurpose::HandshakeFinish(self.handshake_number),
        });
        Some(transport)
    }
}
