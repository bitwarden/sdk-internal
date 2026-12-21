use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use tracing::warn;

use crate::crypto_provider::noise::NOISE_MAX_MESSAGE_LEN;

/// Transport keys from a completed handshake, and the nonces used with them.
pub(crate) struct TransportState {
    noise: snow::StatelessTransportState,
    // Noise transport messages include a nonce that must be unique for every message encrypted
    // with the same key. The nonce increases monotonically with every sent/received message
    // and is never reset to a lower value. Re-using nonces results in catastrophic
    // cryptographic failure.
    send_nonce: u64,
    // For receiving, skipping nonces is allowed, but never going back.
    receive_nonce: u64,
}

impl From<snow::StatelessTransportState> for TransportState {
    fn from(noise: snow::StatelessTransportState) -> Self {
        Self {
            noise,
            send_nonce: 0,
            receive_nonce: 0,
        }
    }
}

/// A newtype for a plaintext payload carried inside the encrypted noise tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Payload(pub(crate) Vec<u8>);

impl From<Vec<u8>> for Payload {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl AsRef<[u8]> for Payload {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TransportState {
    /// Encrypts the message, mutates the state and returns the transport frame to be sent over
    /// IPC.
    pub(crate) fn send(&mut self, payload: Payload) -> Result<TransportFrame, ()> {
        // Increase nonce. WARNING: Re-used nonces lead to catastrophic
        // crypto failure. Ensure this increases always. It is impossible to send 2^64 messages
        // within the lifetime of a session. Nonetheless, the cryptographic guarantees are
        // not upheld, should a nonce ever be re-used, thus we panic in the event that an
        // overflow would occur.
        self.send_nonce = self
            .send_nonce
            .checked_add(1)
            .expect("Nonce should never overflow. It is impossible to send 2^64 messages within the lifetime of a session.");

        let mut buffer = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        let len = self
            .noise
            .write_message(self.send_nonce, payload.as_ref(), &mut buffer)
            .map_err(|_| ())?;
        buffer.truncate(len);

        Ok(TransportFrame {
            payload: buffer.into(),
            nonce: self.send_nonce,
        })
    }

    /// Decrypts the transport frame, mutates the state and returns the plaintext message.
    pub(crate) fn receive(
        &mut self,
        transport_frame: &TransportFrame,
    ) -> Result<Payload, ReceiveError> {
        if transport_frame.nonce <= self.receive_nonce {
            warn!("Ipc message was replayed! Discarding...");
            return Err(ReceiveError::NonceReplay);
        }

        let mut buffer = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        let Ok(len) =
            self.noise
                .read_message(transport_frame.nonce, &transport_frame.payload, &mut buffer)
        else {
            warn!("Failed to decrypt incoming IPC message");
            return Err(ReceiveError::Decryption);
        };

        self.receive_nonce = transport_frame.nonce;
        buffer.truncate(len);
        Ok(Payload(buffer))
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ReceiveError {
    NonceReplay,
    Decryption,
}

/// Wire format — always encrypted with current symmetric keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TransportFrame {
    pub(crate) payload: ByteBuf,
    pub(crate) nonce: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_provider::noise::handshake::{
        CipherSuite, HandshakeInitiator, HandshakeResponder,
    };

    /// Runs a handshake and returns the initiator's and the responder's transport state.
    fn make_pair() -> (TransportState, TransportState) {
        let mut initiator = HandshakeInitiator::new(&CipherSuite::default());
        let mut responder = HandshakeResponder::new(&CipherSuite::default());

        let start = initiator.write_start_message().unwrap();
        responder.read_start_message(&start).unwrap();
        let finish = responder.write_response_message().unwrap();
        initiator.read_response_message(&finish).unwrap();

        (initiator.into_transport(), responder.into_transport())
    }

    #[test]
    fn test_send_and_receive_payload() {
        let (mut sender, mut receiver) = make_pair();

        let payload: Payload = b"ping".to_vec().into();
        let frame = sender.send(payload).expect("send should succeed");
        let received = receiver.receive(&frame).expect("receive should succeed");

        assert_eq!(received.as_ref(), b"ping");
    }

    #[test]
    fn test_send_and_receive_multiple_messages() {
        let (mut sender, mut receiver) = make_pair();

        for i in 0..5 {
            let payload: Payload = format!("msg-{i}").into_bytes().into();
            let frame = sender.send(payload).expect("send should succeed");
            let received = receiver.receive(&frame).expect("receive should succeed");
            assert_eq!(received.as_ref(), format!("msg-{i}").as_bytes());
        }
    }

    #[test]
    fn test_nonce_replay_is_rejected() {
        let (mut sender, mut receiver) = make_pair();

        let payload: Payload = b"first".to_vec().into();
        let frame = sender.send(payload).expect("send should succeed");

        // First receive succeeds
        let replayed_frame = frame.clone();
        receiver
            .receive(&frame)
            .expect("first receive should succeed");

        // Replaying the same frame (same nonce) should fail
        let result = receiver.receive(&replayed_frame);
        assert!(result.is_err(), "replayed frame must be rejected");
    }

    #[test]
    fn test_old_nonce_is_rejected() {
        let (mut sender, mut receiver) = make_pair();

        // Send two messages
        let msg1: Payload = b"first".to_vec().into();
        let msg2: Payload = b"second".to_vec().into();
        let frame1 = sender.send(msg1).expect("send should succeed");
        let frame2 = sender.send(msg2).expect("send should succeed");

        // Receive the second message first (higher nonce)
        receiver.receive(&frame2).expect("receive should succeed");

        // Now try to receive the first message (lower nonce) — should be rejected
        let result = receiver.receive(&frame1);
        assert!(result.is_err(), "out-of-order lower nonce must be rejected");
    }

    #[test]
    fn test_decryption_with_tampered_ciphertext_fails() {
        let (mut sender, mut receiver) = make_pair();

        let payload: Payload = b"important".to_vec().into();
        let mut frame = sender.send(payload).expect("send should succeed");

        // Tamper with the ciphertext
        frame.payload[0] ^= 0xFF;

        let result = receiver.receive(&frame);
        assert!(result.is_err(), "tampered ciphertext must fail decryption");
    }
}
