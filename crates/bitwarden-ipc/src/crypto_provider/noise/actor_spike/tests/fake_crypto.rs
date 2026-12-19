//! Fake [`NoiseHandshakeCrypto`] for the model checker: handshake ids instead of keys.
//!
//! Real keys are random, so the model checker could not tell two equal states apart. The fake
//! crypto is deterministic and keeps the rules that matter to the session:
//! - a HandshakeFinish verifies only for the initiator whose HandshakeStart had the same id;
//! - a ciphertext decrypts only with keys of the same id;
//! - a ciphertext with a nonce that is not higher than the last one received is a replay.

use super::super::noise_crypto::{DecryptError, NoiseHandshakeCrypto};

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
