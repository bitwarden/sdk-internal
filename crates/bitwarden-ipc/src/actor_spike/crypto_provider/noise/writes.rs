//! The results of the writes that the provider asked for.

use super::{handshake_crypto::NoiseHandshakeCrypto, reset::*, state::*};
use crate::actor_spike::traits::crypto_provider::SendError;

impl<Keys: NoiseHandshakeCrypto> NoiseCryptoProvider<Keys> {
    /// A write that the session asked for completed.
    pub(super) fn on_write_completed(
        &mut self,
        state: NoiseSessionState<Keys>,
        purpose: WritePurpose,
        ok: bool,
        actions: &mut Vec<NoiseAction<Keys>>,
    ) -> NoiseSessionState<Keys> {
        let current = self.handshake_number;
        match (purpose, state) {
            (WritePurpose::Send(id), state) => {
                let result = if ok {
                    Ok(())
                } else {
                    Err(SendError::WriteFailed)
                };
                actions.push(NoiseAction::CompleteSend { id, result });
                state
            }
            // The peer never got the HandshakeStart, so no HandshakeFinish will come.
            (
                WritePurpose::HandshakeStart(number),
                NoiseSessionState::Initiating { waiting_sends, .. },
            ) if number == current && !ok => {
                actions.push(NoiseAction::CancelHandshakeTimer);
                fail_all(waiting_sends, SendError::WriteFailed, actions);
                NoiseSessionState::Idle
            }
            (
                WritePurpose::HandshakeFinish(number),
                NoiseSessionState::Responding {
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
                    NoiseSessionState::Established { transport }
                } else {
                    // The peer never got the keys.
                    fail_all(waiting_sends, SendError::WriteFailed, actions);
                    NoiseSessionState::Idle
                }
            }
            // A successful HandshakeStart write changes nothing: the session waits for the
            // HandshakeFinish. A result for an earlier handshake is stale.
            (_, state) => state,
        }
    }
}
