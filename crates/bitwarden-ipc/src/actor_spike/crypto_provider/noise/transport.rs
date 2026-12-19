//! Transport frames: encrypting sends, decrypting and delivering the peer's frames, and the
//! frames that arrived during a handshake.

use std::collections::VecDeque;

use super::{
    handshake_crypto::{DecryptError, NoiseHandshakeCrypto},
    reset::*,
    state::*,
};
use crate::actor_spike::traits::crypto_provider::SendId;

impl<Keys: NoiseHandshakeCrypto> NoiseCryptoProvider<Keys> {
    /// The peer sends an encrypted payload.
    pub(super) fn on_transport_frame(
        &mut self,
        state: NoiseSessionState<Keys>,
        ciphertext: Keys::Ciphertext,
        actions: &mut Vec<NoiseAction<Keys>>,
    ) -> NoiseSessionState<Keys> {
        match state {
            // No keys to decrypt it with. Tell the peer that its session is gone.
            NoiseSessionState::Idle => {
                send_crypto_invalidated(actions);
                NoiseSessionState::Idle
            }
            // The peer may already have the keys of this handshake. Keep the frame until this
            // peer has them too.
            NoiseSessionState::Initiating {
                initiator,
                my_start,
                waiting_sends,
                mut buffered_frames,
            } => {
                buffered_frames.push_back(ciphertext);
                NoiseSessionState::Initiating {
                    initiator,
                    my_start,
                    waiting_sends,
                    buffered_frames,
                }
            }
            NoiseSessionState::Responding {
                mut transport,
                waiting_sends,
            } => {
                let keys_match = self.decrypt_and_deliver(&mut transport, &ciphertext, actions);
                let state = NoiseSessionState::Responding {
                    transport,
                    waiting_sends,
                };
                reset_unless(keys_match, state, actions)
            }
            NoiseSessionState::Established { mut transport } => {
                let keys_match = self.decrypt_and_deliver(&mut transport, &ciphertext, actions);
                reset_unless(
                    keys_match,
                    NoiseSessionState::Established { transport },
                    actions,
                )
            }
        }
    }

    pub(super) fn encrypt_and_write(
        &mut self,
        transport: &mut Keys::Transport,
        id: SendId,
        plaintext: Keys::Plaintext,
        actions: &mut Vec<NoiseAction<Keys>>,
    ) {
        let ciphertext = self.keys.encrypt(transport, plaintext);
        actions.push(NoiseAction::Write {
            frame: NoiseFrame::Transport(ciphertext),
            purpose: WritePurpose::Send(id),
        });
    }

    /// Decrypts a transport frame and delivers its payload. Returns `false` if the frame does not
    /// verify with these keys.
    pub(super) fn decrypt_and_deliver(
        &mut self,
        transport: &mut Keys::Transport,
        ciphertext: &Keys::Ciphertext,
        actions: &mut Vec<NoiseAction<Keys>>,
    ) -> bool {
        match self.keys.decrypt(transport, ciphertext) {
            Ok(plaintext) => {
                actions.push(NoiseAction::Deliver(plaintext));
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
    pub(super) fn decrypt_buffered_frames(
        &mut self,
        transport: &mut Keys::Transport,
        buffered_frames: VecDeque<Keys::Ciphertext>,
        actions: &mut Vec<NoiseAction<Keys>>,
    ) {
        for ciphertext in buffered_frames {
            if let Ok(plaintext) = self.keys.decrypt(transport, &ciphertext) {
                actions.push(NoiseAction::Deliver(plaintext));
            }
        }
    }
}
