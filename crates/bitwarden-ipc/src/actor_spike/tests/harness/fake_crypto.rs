//! Fake [`NoiseHandshakeCrypto`] for the model checker: handshake ids instead of keys.
//!
//! Real keys are random, so the model checker could not tell two equal states apart. The fake
//! crypto is deterministic and keeps the rules that matter to the session:
//! - a HandshakeFinish verifies only for the initiator whose HandshakeStart had the same id;
//! - a ciphertext decrypts only with keys of the same id;
//! - a ciphertext with a nonce that is not higher than the last one received is a replay.

use crate::actor_spike::{
    crypto_provider::noise::{
        NoiseFrame,
        handshake_crypto::{DecryptError, NoiseFrameEncoding, NoiseHandshakeCrypto},
    },
    traits::crypto_provider::Message,
};

/// Stands for the keys of one handshake. Peer A uses even ids and peer B odd ids, so the two
/// peers never pick the same id.
pub(crate) type HandshakeId = u8;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct FakeCrypto {
    /// 0 for peer A, 1 for peer B.
    peer_bit: u8,
    /// How many handshakes this peer started.
    pub(crate) handshakes_started: u8,
}

impl FakeCrypto {
    pub(crate) fn new(peer_bit: u8) -> Self {
        Self {
            peer_bit,
            handshakes_started: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct FakeTransport {
    pub(crate) handshake: HandshakeId,
    pub(crate) send_nonce: u8,
    pub(crate) receive_nonce: u8,
}

impl FakeTransport {
    fn new(handshake: HandshakeId) -> Self {
        Self {
            handshake,
            send_nonce: 0,
            receive_nonce: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct FakeCiphertext {
    pub(crate) handshake: HandshakeId,
    pub(crate) nonce: u8,
    pub(crate) plaintext: u8,
}

impl NoiseHandshakeCrypto for FakeCrypto {
    type Initiator = HandshakeId;
    type Transport = FakeTransport;
    type StartMessage = HandshakeId;
    type FinishMessage = HandshakeId;
    type Ciphertext = FakeCiphertext;
    type Plaintext = u8;
    type TieBreakKey = HandshakeId;

    fn start_handshake(&mut self) -> (HandshakeId, HandshakeId) {
        let id = self.handshakes_started * 2 + self.peer_bit;
        self.handshakes_started += 1;
        (id, id)
    }

    fn respond(&mut self, start: &HandshakeId) -> Option<(FakeTransport, HandshakeId)> {
        Some((FakeTransport::new(*start), *start))
    }

    fn read_finish(
        &mut self,
        initiator: HandshakeId,
        finish: &HandshakeId,
    ) -> Result<FakeTransport, HandshakeId> {
        if initiator != *finish {
            return Err(initiator);
        }
        Ok(FakeTransport::new(initiator))
    }

    fn encrypt(&mut self, transport: &mut FakeTransport, plaintext: u8) -> FakeCiphertext {
        transport.send_nonce += 1;
        FakeCiphertext {
            handshake: transport.handshake,
            nonce: transport.send_nonce,
            plaintext,
        }
    }

    fn decrypt(
        &mut self,
        transport: &mut FakeTransport,
        ciphertext: &FakeCiphertext,
    ) -> Result<u8, DecryptError> {
        if ciphertext.handshake != transport.handshake {
            return Err(DecryptError::Invalid);
        }
        if ciphertext.nonce <= transport.receive_nonce {
            return Err(DecryptError::Replay);
        }
        transport.receive_nonce = ciphertext.nonce;
        Ok(ciphertext.plaintext)
    }

    fn tie_break_key(start: &HandshakeId) -> HandshakeId {
        *start
    }
}

/// Fake frames on the wire, so that clients can run the Noise session with fake keys. A frame is
/// its kind byte followed by its fields; a payload is one byte.
impl NoiseFrameEncoding for FakeCrypto {
    const MAX_PAYLOAD_LEN: usize = usize::MAX;

    fn encode(frame: NoiseFrame<Self>) -> Message {
        let bytes = match frame {
            NoiseFrame::HandshakeStart(id) => vec![0, id],
            NoiseFrame::HandshakeFinish(id) => vec![1, id],
            NoiseFrame::Transport(ciphertext) => vec![
                2,
                ciphertext.handshake,
                ciphertext.nonce,
                ciphertext.plaintext,
            ],
            NoiseFrame::CryptoInvalidated => vec![3],
        };
        Message::new(bytes, None)
    }

    fn decode(message: &Message) -> Option<NoiseFrame<Self>> {
        match message.payload.as_slice() {
            [0, id] => Some(NoiseFrame::HandshakeStart(*id)),
            [1, id] => Some(NoiseFrame::HandshakeFinish(*id)),
            [2, handshake, nonce, plaintext] => Some(NoiseFrame::Transport(FakeCiphertext {
                handshake: *handshake,
                nonce: *nonce,
                plaintext: *plaintext,
            })),
            [3] => Some(NoiseFrame::CryptoInvalidated),
            _ => None,
        }
    }

    fn plaintext(message: Message) -> u8 {
        match message.payload.as_slice() {
            [byte] => *byte,
            _ => panic!("a fake payload is one byte"),
        }
    }

    fn message(plaintext: u8) -> Message {
        Message::new(vec![plaintext], None)
    }
}
