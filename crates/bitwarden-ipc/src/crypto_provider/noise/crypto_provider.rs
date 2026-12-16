use serde::{Deserialize, Serialize};
use tracing::warn;

use super::peer_crypto_provider::PeerMap;
#[cfg(test)]
pub(crate) use super::peer_crypto_provider::SessionsProbe;
use crate::{
    crypto_provider::noise::{
        NOISE_MAX_MESSAGE_LEN, NOISE_TAG_LEN,
        handshake::{HandshakeFinishMessage, HandshakeStartMessage},
        transport_state::TransportFrame,
    },
    endpoint::Endpoint,
    error::{ErrorKind, IpcErrorKind},
    message::{IncomingMessage, OutgoingMessage},
    traits::{
        CommunicationBackend, CommunicationBackendReceiver, CryptoProvider, SessionRepository,
    },
};

/// A `CryptoProvider` that encrypts IPC traffic using the Noise protocol.
///
/// Sessions live in memory for the lifetime of the provider. The [`SessionRepository`] passed to
/// [`CryptoProvider`] methods is not used.
#[derive(Default)]
pub struct NoiseCryptoProvider {
    peers: PeerMap,
}

impl NoiseCryptoProvider {
    /// Creates a provider with no sessions established.
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn probe(&self) -> SessionsProbe {
        SessionsProbe(self.peers.clone())
    }
}

#[derive(Debug)]
pub enum NoiseCryptoProviderError {
    /// A protocol error (missing message, malformed message)
    HandshakeProtocol,
    /// A timeout waiting for a message
    Timeout,
    /// The destination could not be reached (the underlying transport is not connected).
    TransportUnreachable,
    /// Could not send via the underlying transport. `kind` is the underlying backend error's
    /// [`IpcErrorKind`] classification.
    TransportSend { kind: ErrorKind },
    /// Could not receive via the underlying transport. `kind` is the underlying backend error's
    /// [`IpcErrorKind`] classification.
    TransportReceive { kind: ErrorKind },
    /// A cryptographic error. In most cases, such messages are just dropped.
    DecryptionFailure,
    /// The handshake ended without a session: a collision, an invalidation, or an invalid
    /// response. The next send handshakes again.
    HandshakeAborted,
    /// The session was reset between the handshake and encrypting the message.
    SessionReset,
}

impl IpcErrorKind for NoiseCryptoProviderError {
    fn kind(&self) -> ErrorKind {
        match self {
            // A bad/missing handshake frame from one peer does not affect the shared client; the
            // peer can retry the handshake.
            NoiseCryptoProviderError::HandshakeProtocol => ErrorKind::Other,
            // The next send handshakes again.
            NoiseCryptoProviderError::HandshakeAborted => ErrorKind::Other,
            // The next send handshakes again.
            NoiseCryptoProviderError::SessionReset => ErrorKind::Other,
            // The handshake is retryable on a subsequent send.
            NoiseCryptoProviderError::Timeout => ErrorKind::Other,
            // A decryption failure only affects the offending message, which is dropped.
            NoiseCryptoProviderError::DecryptionFailure => ErrorKind::Other,
            // An unreachable destination; the message simply could not be delivered.
            NoiseCryptoProviderError::TransportUnreachable => ErrorKind::Unreachable,
            // Defer to the underlying backend's classification, captured at construction.
            NoiseCryptoProviderError::TransportSend { kind }
            | NoiseCryptoProviderError::TransportReceive { kind } => *kind,
        }
    }
}

/// Session state for the Noise crypto provider. Unused: the provider keeps sessions in memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoiseCryptoProviderState;

impl<Com, Ses> CryptoProvider<Com, Ses> for NoiseCryptoProvider
where
    Com: CommunicationBackend,
    Ses: SessionRepository<NoiseCryptoProviderState>,
{
    type Session = NoiseCryptoProviderState;
    type SendError = NoiseCryptoProviderError;
    type ReceiveError = NoiseCryptoProviderError;

    fn max_payload_len(&self) -> usize {
        NOISE_MAX_MESSAGE_LEN - NOISE_TAG_LEN
    }

    async fn send(
        &self,
        communication: &Com,
        _sessions: &Ses,
        message: OutgoingMessage,
    ) -> Result<(), Self::SendError> {
        self.peers
            .get(&message.destination)
            .send(communication, message)
            .await
    }

    async fn receive(
        &self,
        receiver: &Com::Receiver,
        communication: &Com,
        _sessions: &Ses,
    ) -> Result<IncomingMessage, Self::ReceiveError> {
        loop {
            let message = receiver
                .receive()
                .await
                .map_err(|e| NoiseCryptoProviderError::TransportReceive { kind: e.kind() })?;
            let peer: Endpoint = message.source.clone().into();

            let Ok(frame) = Frame::from_cbor(&message.payload) else {
                warn!("Received malformed cbor message, ignoring");
                continue;
            };

            let received = self.peers.get(&peer).receive(communication, frame).await?;
            let Some(payload) = received else {
                continue;
            };
            return Ok(IncomingMessage {
                payload,
                destination: message.destination,
                source: message.source,
                topic: message.topic,
            });
        }
    }
}

/// The raw frame that is sent via IPC.
#[derive(Serialize, Deserialize)]
pub(super) enum Frame {
    // Handshake Frames
    HandshakeStart(HandshakeStartMessage),
    HandshakeFinish(HandshakeFinishMessage),
    // After the handshake is done, transport frames are used to wrap ciphertexts
    TransportFrame(TransportFrame),
    // If crypto is invalidated, this message is sent by the device noticing
    // the invalidation so that both sides reset the crypto.
    CryptoInvalidated,
}

impl Frame {
    pub(crate) fn to_cbor(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        ciborium::into_writer(self, &mut buffer).expect("Ciborium serialization should not fail");
        buffer
    }

    pub(crate) fn from_cbor(buffer: &[u8]) -> Result<Self, ()> {
        ciborium::from_reader(buffer).map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, time::Duration};

    use serde_bytes::ByteBuf;

    use crate::{
        IpcClientImpl,
        crypto_provider::noise::{
            crypto_provider::{Frame, NoiseCryptoProvider},
            handshake::{CipherSuite, HandshakeInitiator},
            transport_state::TransportFrame,
        },
        endpoint::{Endpoint, Source},
        ipc_client_trait::IpcClient,
        message::{IncomingMessage, OutgoingMessage},
        traits::{
            CommunicationBackend, CryptoProvider, InMemorySessionRepository,
            TestCommunicationBackend, TestTwoWayCommunicationBackend,
        },
    };

    #[tokio::test]
    async fn ping_pong() {
        let (provider_1, provider_2) = TestTwoWayCommunicationBackend::new();

        let session_map_1 = InMemorySessionRepository::new(HashMap::new());
        let client_1 = IpcClientImpl::new(NoiseCryptoProvider::new(), provider_1, session_map_1);
        let _ = client_1.start(None).await;
        let mut recv_1 = client_1.subscribe(None).await.unwrap();

        let session_map_2 = InMemorySessionRepository::new(HashMap::new());
        let client_2 = IpcClientImpl::new(NoiseCryptoProvider::new(), provider_2, session_map_2);
        let _ = client_2.start(None).await;
        let mut recv_2 = client_2.subscribe(None).await.unwrap();

        let handle_1 = tokio::spawn(async move {
            let mut val: u8 = 0;
            for _ in 0..255 {
                let message = OutgoingMessage {
                    payload: vec![val],
                    destination: Endpoint::DesktopMain,
                    topic: None,
                };
                client_1.send(message).await.unwrap();
                let recv_message = recv_1.receive(None).await.unwrap();
                val = recv_message.payload[0] + 1;
            }
        });

        let handle_2 = tokio::spawn(async move {
            for _ in 0..255 {
                let recv_message = recv_2.receive(None).await.unwrap();
                let val = recv_message.payload[0];
                if val == 255 {
                    break;
                }

                client_2
                    .send(OutgoingMessage {
                        payload: vec![val],
                        destination: Endpoint::DesktopMain,
                        topic: None,
                    })
                    .await
                    .unwrap();
            }
        });

        let _ = tokio::join!(handle_1, handle_2);
    }

    #[tokio::test]
    async fn undecryptable_invalidates() {
        let backend = TestCommunicationBackend::new();
        let sessions = InMemorySessionRepository::new(HashMap::new());
        let provider = NoiseCryptoProvider::new();
        let probe = provider.probe();
        let receiver = backend.subscribe().await;

        // Establish a session for the peer, then send a frame its keys cannot decrypt.
        let mut initiator =
            HandshakeInitiator::new(&CipherSuite::Noise_NN_25519_ChaChaPoly_BLAKE2s);
        let start = initiator.write_start_message().unwrap();
        let undecryptable = TransportFrame {
            payload: ByteBuf::from(vec![0u8; 32]),
            nonce: 1,
        };
        for frame in [
            Frame::HandshakeStart(start),
            Frame::TransportFrame(undecryptable),
        ] {
            backend.push_incoming(IncomingMessage {
                payload: frame.to_cbor(),
                destination: Endpoint::DesktopMain,
                source: Source::DesktopMain,
                topic: None,
            });
        }

        // `receive` loops until a frame decrypts, so bound it.
        let _ = tokio::time::timeout(
            Duration::from_millis(100),
            provider.receive(&receiver, &backend, &sessions),
        )
        .await;

        let replies: Vec<_> = backend
            .outgoing()
            .await
            .iter()
            .map(|m| Frame::from_cbor(&m.payload))
            .collect();
        assert!(
            replies
                .iter()
                .any(|f| matches!(f, Ok(Frame::CryptoInvalidated))),
            "expected a CryptoInvalidated reply"
        );
        assert!(
            !probe.has_session(&Endpoint::DesktopMain),
            "expected the local session to be dropped"
        );
    }
}
