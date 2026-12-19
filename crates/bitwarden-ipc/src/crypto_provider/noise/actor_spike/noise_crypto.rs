//! The crypto of the Noise session: the [`NoiseHandshakeCrypto`] trait, its real implementation
//! [`SnowCrypto`], and the conversion between the session's [`Frame`] and the wire frame.
//!
//! The fake implementation for the model checker is in `tests/fake_crypto.rs`.

use super::{session::Frame, session_protocol::Message};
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

/// A transport frame and the topic that travels in clear next to it.
#[derive(Debug, Clone)]
pub(crate) struct TopicFrame {
    pub(crate) frame: TransportFrame,
    pub(crate) topic: Option<String>,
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
    /// The topic is not encrypted, so it stays next to the frame.
    type Ciphertext = TopicFrame;
    type Plaintext = Message;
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

    fn encrypt(&mut self, transport: &mut TransportState, plaintext: Message) -> TopicFrame {
        let frame = transport
            .send(plaintext.payload.into())
            .expect("encryption should not fail");
        TopicFrame {
            frame,
            topic: plaintext.topic,
        }
    }

    fn decrypt(
        &mut self,
        transport: &mut TransportState,
        ciphertext: &TopicFrame,
    ) -> Result<Message, DecryptError> {
        match transport.receive(&ciphertext.frame) {
            Ok(payload) => Ok(Message::new(payload.0, ciphertext.topic.clone())),
            Err(ReceiveError::NonceReplay) => Err(DecryptError::Replay),
            Err(ReceiveError::Decryption) => Err(DecryptError::Invalid),
        }
    }

    fn tie_break_key(start: &HandshakeStartMessage) -> Vec<u8> {
        start.noise_frame.clone()
    }
}

/// Encodes the session's frame as the crypto provider does: the CBOR bytes of its wire frame,
/// and, for a transport frame, the topic in clear. Handshake and control frames have no topic.
pub(crate) fn to_wire(frame: Frame<SnowCrypto>) -> Message {
    let (frame, topic) = match frame {
        Frame::HandshakeStart(start) => (WireFrame::HandshakeStart(start), None),
        Frame::HandshakeFinish(finish) => (WireFrame::HandshakeFinish(finish), None),
        Frame::Transport(TopicFrame { frame, topic }) => (WireFrame::TransportFrame(frame), topic),
        Frame::CryptoInvalidated => (WireFrame::CryptoInvalidated, None),
    };
    Message::new(frame.to_cbor(), topic)
}

/// Decodes a frame that the crypto provider or [`to_wire`] encoded. Returns `None` if the bytes
/// are not a frame.
pub(crate) fn from_wire(message: &Message) -> Option<Frame<SnowCrypto>> {
    let frame = match WireFrame::from_cbor(&message.payload).ok()? {
        WireFrame::HandshakeStart(start) => Frame::HandshakeStart(start),
        WireFrame::HandshakeFinish(finish) => Frame::HandshakeFinish(finish),
        WireFrame::TransportFrame(frame) => Frame::Transport(TopicFrame {
            frame,
            topic: message.topic.clone(),
        }),
        WireFrame::CryptoInvalidated => Frame::CryptoInvalidated,
    };
    Some(frame)
}
