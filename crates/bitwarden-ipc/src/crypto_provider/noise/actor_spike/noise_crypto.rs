//! The crypto of the Noise session: the [`NoiseHandshakeCrypto`] trait, its real implementation
//! [`SnowCrypto`], and the conversion between the session's [`Frame`] and the wire frame.
//!
//! The fake implementation for the model checker is in `tests/fake_crypto.rs`.

use super::session::Frame;
use crate::crypto_provider::noise::{
    crypto_provider::Frame as WireFrame,
    handshake::{
        CipherSuite, HandshakeFinishMessage, HandshakeInitiator, HandshakeResponder,
        HandshakeStartMessage,
    },
    transport_state::{ReceiveError, TransportFrame, TransportState},
};

/// Why a transport frame did not give a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DecryptError {
    /// The nonce is not higher than the last one received. The frame is dropped.
    Replay,
    /// The frame does not verify with these keys.
    Invalid,
}

/// The handshake and transport crypto of the Noise
/// [`PeerSession`](super::session::PeerSession): a two-message handshake (HandshakeStart, then
/// HandshakeFinish), then transport encryption with the keys it gives.
///
/// This trait is specific to the Noise session. It is not the IPC framework's crypto extension
/// point. It exists so that the same session code runs with real Noise keys ([`SnowCrypto`]) and
/// with fake key ids in the model checker, which must compare and hash every state.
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

/// The real crypto: the snow-based Noise NN handshake from `handshake.rs` and the transport from
/// `transport_state.rs`. It holds no state; the snow handshake and transport states live in the
/// session.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SnowCrypto;

impl NoiseHandshakeCrypto for SnowCrypto {
    type Initiator = HandshakeInitiator;
    type Transport = TransportState;
    type StartMessage = HandshakeStartMessage;
    type FinishMessage = HandshakeFinishMessage;
    type Ciphertext = TransportFrame;
    type Plaintext = Vec<u8>;
    /// In Noise NN, the first message is `-> e` with an empty payload, so the noise frame is the
    /// initiator's ephemeral public key. Both peers see both HandshakeStarts.
    type TieBreakKey = Vec<u8>;

    fn start_handshake(&mut self) -> (HandshakeInitiator, HandshakeStartMessage) {
        let mut initiator = HandshakeInitiator::new(&CipherSuite::default());
        let start = initiator
            .write_start_message()
            .expect("Handshake start message should be buildable");
        (initiator, start)
    }

    fn respond(
        &mut self,
        start: &HandshakeStartMessage,
    ) -> Option<(TransportState, HandshakeFinishMessage)> {
        let mut responder = HandshakeResponder::new(&start.ciphersuite);
        responder.read_start_message(start).ok()?;
        let finish = responder.write_response_message().ok()?;
        Some((responder.into_transport(), finish))
    }

    fn read_finish(
        &mut self,
        mut initiator: HandshakeInitiator,
        finish: &HandshakeFinishMessage,
    ) -> Result<TransportState, HandshakeInitiator> {
        if initiator.read_response_message(finish).is_err() {
            return Err(initiator);
        }
        Ok(initiator.into_transport())
    }

    fn encrypt(&mut self, transport: &mut TransportState, plaintext: Vec<u8>) -> TransportFrame {
        transport
            .send(plaintext.into())
            .expect("encryption should not fail")
    }

    fn decrypt(
        &mut self,
        transport: &mut TransportState,
        ciphertext: &TransportFrame,
    ) -> Result<Vec<u8>, DecryptError> {
        match transport.receive(ciphertext) {
            Ok(payload) => Ok(payload.0),
            Err(ReceiveError::NonceReplay) => Err(DecryptError::Replay),
            Err(ReceiveError::Decryption) => Err(DecryptError::Invalid),
        }
    }

    fn tie_break_key(start: &HandshakeStartMessage) -> Vec<u8> {
        start.noise_frame.clone()
    }
}

/// Converts the session's frame to the wire frame of the crypto provider. Both use the same CBOR
/// encoding.
pub(crate) fn to_wire(frame: Frame<SnowCrypto>) -> WireFrame {
    match frame {
        Frame::HandshakeStart(start) => WireFrame::HandshakeStart(start),
        Frame::HandshakeFinish(finish) => WireFrame::HandshakeFinish(finish),
        Frame::Transport(ciphertext) => WireFrame::TransportFrame(ciphertext),
        Frame::CryptoInvalidated => WireFrame::CryptoInvalidated,
    }
}

/// Converts the wire frame of the crypto provider to the session's frame.
pub(crate) fn from_wire(frame: WireFrame) -> Frame<SnowCrypto> {
    match frame {
        WireFrame::HandshakeStart(start) => Frame::HandshakeStart(start),
        WireFrame::HandshakeFinish(finish) => Frame::HandshakeFinish(finish),
        WireFrame::TransportFrame(ciphertext) => Frame::Transport(ciphertext),
        WireFrame::CryptoInvalidated => Frame::CryptoInvalidated,
    }
}
