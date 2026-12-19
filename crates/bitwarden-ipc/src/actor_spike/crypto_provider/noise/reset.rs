//! Dropping the keys: a reset, a CryptoInvalidated from the peer, a stop, and failing the
//! sends that wait.

use super::{handshake_crypto::NoiseHandshakeCrypto, state::*};
use crate::actor_spike::traits::crypto_provider::SendError;

/// The peer reset its session. This peer resets too, except during its own handshake: the
/// HandshakeStart it sent already replaces the peer's session.
pub(super) fn on_crypto_invalidated<Keys: NoiseHandshakeCrypto>(
    state: NoiseSessionState<Keys>,
    actions: &mut Vec<NoiseAction<Keys>>,
) -> NoiseSessionState<Keys> {
    match state {
        state @ NoiseSessionState::Initiating { .. } => state,
        state => reset(state, actions),
    }
}

/// The client stops. The sends that wait fail; the session stays (see [`NoiseEvent::Stop`]).
pub(super) fn on_stop<Keys: NoiseHandshakeCrypto>(
    mut state: NoiseSessionState<Keys>,
    actions: &mut Vec<NoiseAction<Keys>>,
) -> NoiseSessionState<Keys> {
    match &mut state {
        NoiseSessionState::Initiating { waiting_sends, .. } => {
            actions.push(NoiseAction::CancelHandshakeTimer);
            fail_all(std::mem::take(waiting_sends), SendError::Stopped, actions);
        }
        NoiseSessionState::Responding { waiting_sends, .. } => {
            fail_all(std::mem::take(waiting_sends), SendError::Stopped, actions);
        }
        NoiseSessionState::Idle | NoiseSessionState::Established { .. } => {}
    }
    state
}

/// Keeps `state` if the peer's frame decrypted. If not, the peer encrypts with keys that this
/// peer does not have: this peer tells the peer and resets, and the peer then resets too.
pub(super) fn reset_unless<Keys: NoiseHandshakeCrypto>(
    keys_match: bool,
    state: NoiseSessionState<Keys>,
    actions: &mut Vec<NoiseAction<Keys>>,
) -> NoiseSessionState<Keys> {
    if keys_match {
        return state;
    }
    send_crypto_invalidated(actions);
    reset(state, actions)
}

/// Drops the session. The sends that wait for it fail.
pub(super) fn reset<Keys: NoiseHandshakeCrypto>(
    state: NoiseSessionState<Keys>,
    actions: &mut Vec<NoiseAction<Keys>>,
) -> NoiseSessionState<Keys> {
    match state {
        NoiseSessionState::Initiating { waiting_sends, .. }
        | NoiseSessionState::Responding { waiting_sends, .. } => {
            actions.push(NoiseAction::CancelHandshakeTimer);
            fail_all(waiting_sends, SendError::Reset, actions);
        }
        NoiseSessionState::Idle | NoiseSessionState::Established { .. } => {}
    }
    NoiseSessionState::Idle
}

pub(super) fn fail_all<Keys: NoiseHandshakeCrypto>(
    waiting_sends: WaitingSends<Keys>,
    error: SendError,
    actions: &mut Vec<NoiseAction<Keys>>,
) {
    for (id, _) in waiting_sends {
        actions.push(NoiseAction::CompleteSend {
            id,
            result: Err(error),
        });
    }
}

pub(super) fn send_crypto_invalidated<Keys: NoiseHandshakeCrypto>(
    actions: &mut Vec<NoiseAction<Keys>>,
) {
    actions.push(NoiseAction::Write {
        frame: NoiseFrame::CryptoInvalidated,
        purpose: WritePurpose::CryptoInvalidated,
    });
}
