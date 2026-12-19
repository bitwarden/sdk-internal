//! [`SnowCrypto`]: the real keys of [`NoiseCryptoProvider`](super::NoiseCryptoProvider), and the
//! conversion between its frames and the wire frames of the crate's Noise crypto provider.

use super::{
    handshake_crypto::{DecryptError, NoiseFrameEncoding, NoiseHandshakeCrypto},
    state::NoiseFrame,
};
use crate::{
    actor_spike::traits::crypto_provider::Message,
    crypto_provider::noise::{
        NOISE_MAX_MESSAGE_LEN, NOISE_TAG_LEN,
        crypto_provider::Frame as WireFrame,
        handshake::{
            CipherSuite, HandshakeFinishMessage, HandshakeInitiator, HandshakeResponder,
            HandshakeStartMessage,
        },
        transport_state::{ReceiveError, TransportFrame, TransportState},
    },
};

/// A transport frame and the topic that travels in clear next to it.
#[derive(Debug, Clone)]
pub(crate) struct TopicFrame {
    pub(crate) frame: TransportFrame,
    pub(crate) topic: Option<String>,
}

/// The real crypto: the snow-based Noise NN handshake and transport of the crate's
/// `crypto_provider::noise`. It holds no state; the snow handshake and transport states live in
/// the provider's state.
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

/// Encodes a frame as the crate's Noise crypto provider does: the CBOR bytes of its wire frame,
/// and, for a transport frame, the topic in clear. Handshake and control frames have no topic.
pub(crate) fn to_wire(frame: NoiseFrame<SnowCrypto>) -> Message {
    let (frame, topic) = match frame {
        NoiseFrame::HandshakeStart(start) => (WireFrame::HandshakeStart(start), None),
        NoiseFrame::HandshakeFinish(finish) => (WireFrame::HandshakeFinish(finish), None),
        NoiseFrame::Transport(TopicFrame { frame, topic }) => {
            (WireFrame::TransportFrame(frame), topic)
        }
        NoiseFrame::CryptoInvalidated => (WireFrame::CryptoInvalidated, None),
    };
    Message::new(frame.to_cbor(), topic)
}

/// Decodes a frame that the crate's Noise crypto provider or [`to_wire`] encoded. Returns `None` if
/// the bytes are not a frame.
pub(crate) fn from_wire(message: &Message) -> Option<NoiseFrame<SnowCrypto>> {
    let frame = match WireFrame::from_cbor(&message.payload).ok()? {
        WireFrame::HandshakeStart(start) => NoiseFrame::HandshakeStart(start),
        WireFrame::HandshakeFinish(finish) => NoiseFrame::HandshakeFinish(finish),
        WireFrame::TransportFrame(frame) => NoiseFrame::Transport(TopicFrame {
            frame,
            topic: message.topic.clone(),
        }),
        WireFrame::CryptoInvalidated => NoiseFrame::CryptoInvalidated,
    };
    Some(frame)
}

impl NoiseFrameEncoding for SnowCrypto {
    /// The largest Noise message, less its authentication tag, as for the crypto provider.
    const MAX_PAYLOAD_LEN: usize = NOISE_MAX_MESSAGE_LEN - NOISE_TAG_LEN;

    fn encode(frame: NoiseFrame<Self>) -> Message {
        to_wire(frame)
    }

    fn decode(message: &Message) -> Option<NoiseFrame<Self>> {
        from_wire(message)
    }

    fn plaintext(message: Message) -> Message {
        message
    }

    fn message(plaintext: Message) -> Message {
        plaintext
    }
}
