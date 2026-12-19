//! A send from the app: queue it during a handshake, start a handshake, or encrypt and
//! write it.

use super::{handshake_crypto::NoiseHandshakeCrypto, state::*};
use crate::actor_spike::traits::crypto_provider::SendId;

impl<Keys: NoiseHandshakeCrypto> NoiseCryptoProvider<Keys> {
    /// The app sends a payload. Without a session, this starts a handshake. During a handshake,
    /// the send waits for the keys.
    pub(super) fn on_send(
        &mut self,
        mut state: NoiseSessionState<Keys>,
        id: SendId,
        plaintext: Keys::Plaintext,
        actions: &mut Vec<NoiseAction<Keys>>,
    ) -> NoiseSessionState<Keys> {
        match &mut state {
            NoiseSessionState::Idle => return self.start_handshake(id, plaintext, actions),
            NoiseSessionState::Initiating { waiting_sends, .. } => {
                // An empty queue means that the timer fired for the earlier sends. Start it again,
                // so that this send also waits for one timeout at most.
                if waiting_sends.is_empty() {
                    actions.push(NoiseAction::StartHandshakeTimer(self.handshake_number));
                }
                waiting_sends.push_back((id, plaintext));
            }
            NoiseSessionState::Responding { waiting_sends, .. } => {
                waiting_sends.push_back((id, plaintext));
            }
            NoiseSessionState::Established { transport } => {
                self.encrypt_and_write(transport, id, plaintext, actions);
            }
        }
        state
    }
}
