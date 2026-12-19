//! The crypto that [`NoiseCryptoProvider`](super::NoiseCryptoProvider) needs, behind the [`NoiseHandshakeCrypto`] trait, and
//! how its frames look on the wire ([`NoiseFrameEncoding`]).
//!
//! The real implementation is in `snow_crypto.rs`. The fake one, for the model checker, is in
//! `actor_spike/tests/fake_crypto.rs`.

use super::state::NoiseFrame;
use crate::actor_spike::traits::crypto_provider::Message;

/// Why a transport frame did not give a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DecryptError {
    /// The nonce is not higher than the last one received. The frame is dropped.
    Replay,
    /// The frame does not verify with these keys.
    Invalid,
}

/// The handshake and transport crypto of [`NoiseCryptoProvider`](super::NoiseCryptoProvider): a two-message handshake
/// (HandshakeStart, then HandshakeFinish), then transport encryption with the keys it gives.
///
/// This trait is internal to the Noise provider. It is not the IPC framework's crypto extension
/// point (that is `CryptoProvider`). It exists so that the same Noise code runs with real keys
/// ([`SnowCrypto`](super::snow_crypto::SnowCrypto)) and with fake key ids in the model checker,
/// which must compare and hash every state.
pub(crate) trait NoiseHandshakeCrypto {
    /// The initiator's handshake state between its HandshakeStart and the HandshakeFinish.
    type Initiator;
    /// The keys and nonces of an established session.
    type Transport;
    type StartMessage: Clone;
    type FinishMessage;
    type Ciphertext;
    type Plaintext;
    /// A value that both peers compute the same way from a HandshakeStart. When both peers start
    /// a handshake at the same time, it decides which of the two handshakes goes on.
    type TieBreakKey: Ord;

    /// Starts a handshake as initiator.
    fn start_handshake(&mut self) -> (Self::Initiator, Self::StartMessage);
    /// Answers a HandshakeStart as responder. Returns `None` if the HandshakeStart is malformed.
    fn respond(
        &mut self,
        start: &Self::StartMessage,
    ) -> Option<(Self::Transport, Self::FinishMessage)>;
    /// Reads the HandshakeFinish as initiator. If it does not verify, returns the initiator
    /// unchanged, so that it can read another HandshakeFinish.
    fn read_finish(
        &mut self,
        initiator: Self::Initiator,
        finish: &Self::FinishMessage,
    ) -> Result<Self::Transport, Self::Initiator>;
    fn encrypt(
        &mut self,
        transport: &mut Self::Transport,
        plaintext: Self::Plaintext,
    ) -> Self::Ciphertext;
    fn decrypt(
        &mut self,
        transport: &mut Self::Transport,
        ciphertext: &Self::Ciphertext,
    ) -> Result<Self::Plaintext, DecryptError>;
    fn tie_break_key(start: &Self::StartMessage) -> Self::TieBreakKey;
}

/// How the frames and payloads of a [`NoiseCryptoProvider`](super::NoiseCryptoProvider) look on the wire, for one
/// implementation of the handshake crypto. The provider implements the framework's
/// `CryptoProvider` for every handshake crypto that has an encoding.
pub(crate) trait NoiseFrameEncoding: NoiseHandshakeCrypto {
    /// The largest payload that one send carries.
    const MAX_PAYLOAD_LEN: usize;
    fn encode(frame: NoiseFrame<Self>) -> Message
    where
        Self: Sized;
    /// Returns `None` if the bytes are not a frame.
    fn decode(message: &Message) -> Option<NoiseFrame<Self>>
    where
        Self: Sized;
    fn plaintext(message: Message) -> Self::Plaintext;
    fn message(plaintext: Self::Plaintext) -> Message;
}
