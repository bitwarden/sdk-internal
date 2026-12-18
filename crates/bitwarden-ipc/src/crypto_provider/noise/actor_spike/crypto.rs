//! The crypto that the step function needs, behind a trait, with two implementations:
//! [`SnowCrypto`] (the real Noise NN handshake and transport) and [`AbstractCrypto`] (key ids, for
//! the model checker).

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
    /// The nonce is not higher than the last one received. Drop the frame.
    Replay,
    /// The frame does not verify with these keys.
    Invalid,
}

/// Handshake and transport crypto for one peer.
pub(crate) trait SessionCrypto {
    type Initiator;
    type Transport;
    type Start: Clone;
    type Finish;
    type Ciphertext;
    type Plain;
    /// A value both peers can compute from a HandshakeStart. Used for the collision tie-break.
    type TieKey: Ord;

    fn start_handshake(&mut self) -> (Self::Initiator, Self::Start);
    /// Answers a HandshakeStart as responder. `None` if the Start is malformed.
    fn respond(&mut self, start: &Self::Start) -> Option<(Self::Transport, Self::Finish)>;
    /// Reads the HandshakeFinish. On failure, returns the initiator, which can read another one.
    fn finish(
        &mut self,
        initiator: Self::Initiator,
        finish: &Self::Finish,
    ) -> Result<Self::Transport, Self::Initiator>;
    fn encrypt(&mut self, transport: &mut Self::Transport, plain: Self::Plain) -> Self::Ciphertext;
    fn decrypt(
        &mut self,
        transport: &mut Self::Transport,
        ciphertext: &Self::Ciphertext,
    ) -> Result<Self::Plain, DecryptError>;
    fn tie_key(start: &Self::Start) -> Self::TieKey;
}

// ------------------------------------------------------------------------------------------------
// Abstract crypto for the model checker.

/// A handshake id. Each id stands for one fresh key pair. Ids are unique across both peers.
pub(crate) type Hid = u8;

/// Deterministic crypto with key ids instead of keys. A Finish verifies only against the
/// initiator that wrote the Start with the same id; a ciphertext decrypts only with the same id.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct AbstractCrypto {
    /// 0 for peer A, 1 for peer B. Keeps ids unique across peers.
    pub(crate) peer_bit: u8,
    pub(crate) next: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct AbstractTransport {
    pub(crate) hid: Hid,
    pub(crate) send_nonce: u8,
    pub(crate) receive_nonce: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct AbstractCiphertext {
    pub(crate) hid: Hid,
    pub(crate) nonce: u8,
    pub(crate) plain: u8,
}

impl SessionCrypto for AbstractCrypto {
    type Initiator = Hid;
    type Transport = AbstractTransport;
    type Start = Hid;
    type Finish = Hid;
    type Ciphertext = AbstractCiphertext;
    type Plain = u8;
    type TieKey = Hid;

    fn start_handshake(&mut self) -> (Hid, Hid) {
        let hid = self.next * 2 + self.peer_bit;
        self.next += 1;
        (hid, hid)
    }

    fn respond(&mut self, start: &Hid) -> Option<(AbstractTransport, Hid)> {
        Some((
            AbstractTransport {
                hid: *start,
                send_nonce: 0,
                receive_nonce: 0,
            },
            *start,
        ))
    }

    fn finish(&mut self, initiator: Hid, finish: &Hid) -> Result<AbstractTransport, Hid> {
        if initiator != *finish {
            return Err(initiator);
        }
        Ok(AbstractTransport {
            hid: initiator,
            send_nonce: 0,
            receive_nonce: 0,
        })
    }

    fn encrypt(&mut self, t: &mut AbstractTransport, plain: u8) -> AbstractCiphertext {
        t.send_nonce += 1;
        AbstractCiphertext {
            hid: t.hid,
            nonce: t.send_nonce,
            plain,
        }
    }

    fn decrypt(
        &mut self,
        t: &mut AbstractTransport,
        c: &AbstractCiphertext,
    ) -> Result<u8, DecryptError> {
        if c.hid != t.hid {
            return Err(DecryptError::Invalid);
        }
        if c.nonce <= t.receive_nonce {
            return Err(DecryptError::Replay);
        }
        t.receive_nonce = c.nonce;
        Ok(c.plain)
    }

    fn tie_key(start: &Hid) -> Hid {
        *start
    }
}

// ------------------------------------------------------------------------------------------------
// Real crypto: the snow-based Noise NN from `handshake.rs` and `transport_state.rs`.

/// The real crypto. Stateless: the snow states are the step function's state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SnowCrypto;

impl SessionCrypto for SnowCrypto {
    type Initiator = HandshakeInitiator;
    type Transport = TransportState;
    type Start = HandshakeStartMessage;
    type Finish = HandshakeFinishMessage;
    type Ciphertext = TransportFrame;
    type Plain = Vec<u8>;
    /// For NN, the first message is `-> e` with an empty payload: the noise frame is the
    /// initiator's ephemeral public key. Both peers see both Start frames.
    type TieKey = Vec<u8>;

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

    fn finish(
        &mut self,
        mut initiator: HandshakeInitiator,
        finish: &HandshakeFinishMessage,
    ) -> Result<TransportState, HandshakeInitiator> {
        if initiator.read_response_message(finish).is_err() {
            return Err(initiator);
        }
        Ok(initiator.into_transport())
    }

    fn encrypt(&mut self, transport: &mut TransportState, plain: Vec<u8>) -> TransportFrame {
        transport
            .send(plain.into())
            .expect("encryption should not fail")
    }

    fn decrypt(
        &mut self,
        transport: &mut TransportState,
        ciphertext: &TransportFrame,
    ) -> Result<Vec<u8>, DecryptError> {
        match transport.receive(ciphertext) {
            Ok(p) => Ok(p.0),
            Err(ReceiveError::NonceReplay) => Err(DecryptError::Replay),
            Err(ReceiveError::Decryption) => Err(DecryptError::Invalid),
        }
    }

    fn tie_key(start: &HandshakeStartMessage) -> Vec<u8> {
        start.noise_frame.clone()
    }
}

/// Converts the step function's frame to today's wire `Frame` (same CBOR encoding).
pub(crate) fn to_wire(frame: super::step::Frame<SnowCrypto>) -> WireFrame {
    use super::step::Frame;
    match frame {
        Frame::HandshakeStart(s) => WireFrame::HandshakeStart(s),
        Frame::HandshakeFinish(f) => WireFrame::HandshakeFinish(f),
        Frame::Transport(t) => WireFrame::TransportFrame(t),
        Frame::CryptoInvalidated => WireFrame::CryptoInvalidated,
    }
}

/// Converts today's wire `Frame` to the step function's frame.
pub(crate) fn from_wire(frame: WireFrame) -> super::step::Frame<SnowCrypto> {
    use super::step::Frame;
    match frame {
        WireFrame::HandshakeStart(s) => Frame::HandshakeStart(s),
        WireFrame::HandshakeFinish(f) => Frame::HandshakeFinish(f),
        WireFrame::TransportFrame(t) => Frame::Transport(t),
        WireFrame::CryptoInvalidated => Frame::CryptoInvalidated,
    }
}
