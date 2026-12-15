use std::time::Duration;

use bitwarden_threading::time::timeout;
use serde::{Deserialize, Serialize};
use tracing::{debug, error, info, warn};

use crate::{
    crypto_provider::noise::{
        NOISE_MAX_MESSAGE_LEN, NOISE_TAG_LEN,
        handshake::{
            CipherSuite, HandshakeFinishMessage, HandshakeInitiator, HandshakeResponder,
            HandshakeStartMessage,
        },
        transport_state::{
            PersistentTransportState, ReceiveError, TransportFrame, current_epoch_secs,
        },
    },
    error::{ErrorKind, IpcErrorKind},
    message::{IncomingMessage, OutgoingMessage},
    timeline::{self, Entry, Track},
    traits::{
        CommunicationBackend, CommunicationBackendReceiver, CryptoProvider, SessionRepository,
    },
};

/// A `CryptoProvider` that encrypts IPC traffic using the Noise protocol.
#[derive(Default)]
pub struct NoiseCryptoProvider {
    /// Serializes access to the persisted transport state, so that two concurrent sends cannot
    /// read the same copy and reuse a nonce.
    ///
    /// Held per provider, and so per [`IpcClientImpl`](crate::IpcClientImpl), rather than per
    /// process: the state it protects belongs to one client's session repository, and a
    /// process-wide lock would let one client's handshake — which can wait
    /// [`HANDSHAKE_TIMEOUT_SECS`] for a reply — stall every other client's traffic.
    crypto_state_guard: tokio::sync::Mutex<()>,
}

impl NoiseCryptoProvider {
    /// Creates a provider with no sessions established.
    pub fn new() -> Self {
        Self::default()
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
}

impl IpcErrorKind for NoiseCryptoProviderError {
    fn kind(&self) -> ErrorKind {
        match self {
            // A bad/missing handshake frame from one peer does not affect the shared client; the
            // peer can retry the handshake.
            NoiseCryptoProviderError::HandshakeProtocol => ErrorKind::Other,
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

/// Classify a transport send failure: an unreachable destination becomes the dedicated
/// [`NoiseCryptoProviderError::TransportUnreachable`], while every other failure preserves the
/// underlying backend's fatal/recoverable classification.
fn transport_send_error<E: IpcErrorKind>(e: E) -> NoiseCryptoProviderError {
    match e.kind() {
        ErrorKind::Unreachable => NoiseCryptoProviderError::TransportUnreachable,
        kind => NoiseCryptoProviderError::TransportSend { kind },
    }
}

impl NoiseCryptoProvider {
    async fn perform_handshake<Com, Ses>(
        communication: &Com,
        sessions: &Ses,
        destination: crate::endpoint::Endpoint,
    ) -> Result<(), NoiseCryptoProviderError>
    where
        Com: CommunicationBackend,
        Ses: SessionRepository<NoiseCryptoProviderState>,
    {
        debug!("Starting noise handshake with {:?}", destination);
        let _span = timeline::span(Track::Handshakes, timeline::Duration::Actual, || {
            handshake_entry("Initiator", &destination)
        });

        let mut initiator = HandshakeInitiator::new(&CipherSuite::default());
        let message = initiator
            .write_start_message()
            .expect("Handshake start message should be buildable");
        let receiver = communication.subscribe().await;

        let handshake_frame = Frame::HandshakeStart(message);
        communication
            .send(OutgoingMessage {
                payload: handshake_frame.to_cbor(),
                destination: destination.clone(),
                topic: None,
            })
            .await
            .map_err(transport_send_error)?;

        // Wait for the handshake response (with timeout)
        timeout(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS), async {
            loop {
                let incoming = receiver
                    .receive()
                    .await
                    .map_err(|e| NoiseCryptoProviderError::TransportReceive { kind: e.kind() })?;

                // For concurrent handshakes, ignore messages
                if incoming.source.to_endpoint() != destination {
                    continue;
                }

                // Malformed messages will cancel the handshake
                let Ok(response_frame) = Frame::from_cbor(&incoming.payload) else {
                    return Err(NoiseCryptoProviderError::HandshakeProtocol);
                };

                // Only accept handshake finish messages until the handshake is complete
                if let Frame::HandshakeFinish(handshake_finish) = response_frame {
                    if initiator.read_response_message(&handshake_finish).is_err() {
                        error!("Failed to read handshake response message");
                        return Err(NoiseCryptoProviderError::HandshakeProtocol);
                    }
                    break;
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            debug!(
                "Noise handshake with {:?} timed out after {} seconds",
                destination, HANDSHAKE_TIMEOUT_SECS
            );
            NoiseCryptoProviderError::Timeout
            // Both the timeout error, and errors from within the handshake loop are propagated
            // here, hence the double question mark.
        })??;

        let crypto_state = NoiseCryptoProviderState {
            state: (&mut initiator).into(),
        };
        sessions
            .save(destination.clone(), crypto_state)
            .await
            .expect("Save session should not fail");

        info!(
            "Noise handshake with {:?} completed, session established",
            destination
        );

        Ok(())
    }
}

/// Timeline entry for a handshake, e.g. "Noise handshake" as "Initiator" with "DesktopMain".
fn handshake_entry(role: &str, peer: &crate::endpoint::Endpoint) -> Entry {
    Entry {
        name: "Noise handshake".to_owned(),
        properties: vec![("Role", role.to_owned()), ("Peer", format!("{peer:?}"))],
    }
}

/// Re-handshake interval in seconds. Sessions older than this will automatically
/// re-key on the next send operation.
const REHANDSHAKE_INTERVAL_SECS: u64 = 300;

/// Timeout for waiting for a handshake response from the remote peer.
const HANDSHAKE_TIMEOUT_SECS: u64 = 2;

/// Session state for the Noise crypto provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoiseCryptoProviderState {
    state: PersistentTransportState,
}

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
        sessions: &Ses,
        message: OutgoingMessage,
    ) -> Result<(), Self::SendError> {
        // Send operations *MUST* be serialized, otherwise nonce re-use may happen since
        // concurrent sends may acquire the same copy of the transport state before nonce
        // updating.
        let _crypto_state_guard = self.crypto_state_guard.lock().await;

        let destination = message.destination.clone();

        let crypto_state = sessions
            .get(destination.clone())
            .await
            .expect("Get session should not fail");

        let mut should_handshake = crypto_state.is_none();
        if let Some(state) = crypto_state.as_ref()
            && state.state.should_rehandshake(REHANDSHAKE_INTERVAL_SECS)
        {
            info!(
                "Noise session with {:?} is older than {}s, re-handshaking",
                destination, REHANDSHAKE_INTERVAL_SECS
            );
            sessions
                .remove(destination.clone())
                .await
                .expect("Delete session should not fail");
            should_handshake = true;
        }

        if should_handshake {
            if crypto_state.is_none() {
                debug!(
                    "Noise handshake with {:?} initiated for new session establishment",
                    destination
                );
            } else {
                debug!(
                    "Noise re-handshake with {:?} due to re-handshake interval",
                    destination
                );
            }

            // Propagate every handshake failure, including an unreachable transport. The
            // unreachable case surfaces as `NoiseCryptoProviderError::TransportUnreachable`
            // (non-fatal), which the logging layers intentionally do not log — so it no longer
            // needs to be swallowed here to avoid spam.
            Self::perform_handshake(communication, sessions, destination.clone()).await?;
        }

        let mut crypto_state = sessions
            .get(destination.clone())
            .await
            .expect("Get session should not fail")
            .expect("Session should exist after handshake");

        // Encrypt and send the payload
        let transport_frame = crypto_state
            .state
            .send(message.payload.into())
            .map_err(|_| NoiseCryptoProviderError::DecryptionFailure)?;
        if let Err(e) = communication
            .send(OutgoingMessage {
                payload: Frame::TransportFrame(transport_frame).to_cbor(),
                destination: destination.clone(),
                topic: message.topic,
            })
            .await
            .map_err(transport_send_error)
        {
            match e.kind() {
                ErrorKind::Fatal => {
                    error!(
                        "{:?} fatal error sending message. Clearing cryptographic sessions.",
                        destination
                    );
                    sessions
                        .remove(destination.clone())
                        .await
                        .expect("Delete session should not fail");
                    return Err(e);
                }
                ErrorKind::Unreachable => {
                    // If a destination goes offline, the cryptographic session is torn down.
                    // The next time the destination comes back online, a new handshake will be
                    // performed. If this were not done, then the first message
                    // would always be dropped by the destination,
                    // after the destination process-reloads because it would not be decryptable by
                    // the destination.
                    info!(
                        "{:?} is unreachable. Clearing cryptographic sessions.",
                        destination
                    );
                    sessions
                        .remove(destination.clone())
                        .await
                        .expect("Delete session should not fail");
                    return Err(e);
                }
                // Every other recoverable send failure is still surfaced.
                ErrorKind::Other => {
                    error!(
                        "Recoverable error sending message to {:?}: {:?}",
                        destination, e
                    );
                }
            }
        }

        sessions
            .save(destination, crypto_state)
            .await
            .expect("Save session should not fail");

        Ok(())
    }

    async fn receive(
        &self,
        receiver: &Com::Receiver,
        communication: &Com,
        sessions: &Ses,
    ) -> Result<IncomingMessage, Self::ReceiveError> {
        loop {
            let message = receiver
                .receive()
                .await
                .map_err(|e| NoiseCryptoProviderError::TransportReceive { kind: e.kind() })?;

            // Ensure session exists
            let source_endpoint: crate::endpoint::Endpoint = message.source.clone().into();

            // Decode outer transport frame from wire
            let Ok(transport_frame) = Frame::from_cbor(&message.payload) else {
                warn!("Received malformed cbor message, ignoring");
                continue;
            };

            match transport_frame {
                Frame::HandshakeStart(handshake_start) => {
                    let _span =
                        timeline::span(Track::Handshakes, timeline::Duration::Actual, || {
                            handshake_entry("Responder", &source_endpoint)
                        });
                    let mut responder = HandshakeResponder::new(&handshake_start.ciphersuite);
                    responder
                        .read_start_message(&handshake_start)
                        .map_err(|_| NoiseCryptoProviderError::HandshakeProtocol)?;
                    let response_message = responder
                        .write_response_message()
                        .map_err(|_| NoiseCryptoProviderError::HandshakeProtocol)?;
                    let handshake_frame = Frame::HandshakeFinish(response_message);
                    communication
                        .send(OutgoingMessage {
                            payload: handshake_frame.to_cbor(),
                            destination: source_endpoint.clone(),
                            topic: None,
                        })
                        .await
                        .map_err(transport_send_error)?;

                    let crypto_state = NoiseCryptoProviderState {
                        state: (&mut responder).into(),
                    };
                    // Serializes with `send`, which saves the session it read last. Taken after
                    // the reply is sent.
                    let _crypto_state_guard = self.crypto_state_guard.lock().await;
                    sessions
                        .save(source_endpoint, crypto_state)
                        .await
                        .expect("Save session should not fail");
                }
                Frame::TransportFrame(transport_frame) => {
                    let _crypto_state_guard = self.crypto_state_guard.lock().await;
                    let crypto_state = sessions
                        .get(source_endpoint.clone())
                        .await
                        .expect("Get session should not fail");
                    let Some(mut state) = crypto_state else {
                        debug!("No session for {:?}, waiting for handshake", message.source);
                        let frame = Frame::CryptoInvalidated.to_cbor();
                        communication
                            .send(OutgoingMessage {
                                payload: frame,
                                destination: source_endpoint,
                                topic: None,
                            })
                            .await
                            .map_err(transport_send_error)?;
                        continue;
                    };

                    let payload = match state.state.receive(&transport_frame) {
                        Ok(payload) => payload,
                        Err(ReceiveError::NonceReplay) => continue,
                        // Frames sealed under the previous session can still arrive right after a
                        // handshake; drop them without tearing down the new session.
                        Err(ReceiveError::Decryption)
                            if !state
                                .state
                                .is_older_than(current_epoch_secs(), HANDSHAKE_TIMEOUT_SECS) =>
                        {
                            info!("Failed to decrypt message from {:?}", message.source);
                            continue;
                        }
                        // The peers hold different keys. Reset both sides; the next send
                        // re-handshakes.
                        Err(ReceiveError::Decryption) => {
                            info!(
                                "Failed to decrypt message from {:?}, invalidating session",
                                message.source
                            );
                            sessions
                                .remove(source_endpoint.clone())
                                .await
                                .expect("Delete session should not fail");
                            communication
                                .send(OutgoingMessage {
                                    payload: Frame::CryptoInvalidated.to_cbor(),
                                    destination: source_endpoint,
                                    topic: None,
                                })
                                .await
                                .map_err(transport_send_error)?;
                            continue;
                        }
                    };

                    sessions
                        .save(source_endpoint, state)
                        .await
                        .expect("Save session should not fail");

                    return Ok(IncomingMessage {
                        payload: payload.as_ref().to_vec(),
                        destination: message.destination,
                        source: message.source,
                        topic: message.topic,
                    });
                }
                Frame::CryptoInvalidated => {
                    info!(
                        "Invalidated session for {:?} due to crypto error, deleting session and waiting for handshake",
                        message.source
                    );
                    sessions
                        .remove(source_endpoint)
                        .await
                        .expect("Delete session should not fail");
                }
                _ => continue,
            }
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
    use std::collections::HashMap;

    use crate::{
        IpcClientImpl,
        crypto_provider::noise::{
            crypto_provider::{NoiseCryptoProvider, NoiseCryptoProviderState},
            transport_state::current_epoch_secs,
        },
        endpoint::Endpoint,
        ipc_client_trait::IpcClient,
        message::OutgoingMessage,
        traits::{
            CommunicationBackend, CryptoProvider, InMemorySessionRepository, SessionRepository,
            TestTwoWayCommunicationBackend,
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

    /// Runs `provider.receive` in a loop and forwards every decrypted payload to the returned
    /// channel.
    fn spawn_receive_loop<Com: CommunicationBackend + Clone + 'static>(
        provider: std::sync::Arc<NoiseCryptoProvider>,
        communication: Com,
        sessions: std::sync::Arc<InMemorySessionRepository<NoiseCryptoProviderState>>,
    ) -> tokio::sync::mpsc::UnboundedReceiver<Vec<u8>> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let receiver = communication.subscribe().await;
            loop {
                let Ok(message) = provider
                    .receive(&receiver, &communication, sessions.as_ref())
                    .await
                else {
                    continue;
                };
                let _ = tx.send(message.payload);
            }
        });
        rx
    }

    /// Backdates the session with `peer` by `age_secs`.
    async fn age_session(
        sessions: &InMemorySessionRepository<NoiseCryptoProviderState>,
        peer: Endpoint,
        age_secs: u64,
    ) {
        let mut session = sessions.get(peer.clone()).await.unwrap().unwrap();
        session
            .state
            .set_last_handshake_epoch_secs_for_test(current_epoch_secs() - age_secs);
        sessions.save(peer, session).await.unwrap();
    }

    async fn expect_payload(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>, want: u8) {
        let got = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("payload {want} was not decrypted by the peer"))
            .unwrap();
        assert_eq!(got, vec![want]);
    }

    fn message(val: u8) -> OutgoingMessage {
        OutgoingMessage {
            payload: vec![val],
            destination: Endpoint::DesktopMain,
            topic: None,
        }
    }

    /// A peer that cannot decrypt a transport frame invalidates the session (see
    /// [`super::Frame::CryptoInvalidated`]), so later traffic re-handshakes and decrypts.
    #[tokio::test]
    async fn traffic_recovers_after_desynced_session() {
        let (com_a, com_b) = TestTwoWayCommunicationBackend::new();
        let provider_a = std::sync::Arc::new(NoiseCryptoProvider::new());
        let provider_b = std::sync::Arc::new(NoiseCryptoProvider::new());
        let sessions_a = std::sync::Arc::new(InMemorySessionRepository::new(HashMap::new()));
        let sessions_b = std::sync::Arc::new(InMemorySessionRepository::new(HashMap::new()));

        let _rx_a = spawn_receive_loop(provider_a.clone(), com_a.clone(), sessions_a.clone());
        let mut rx_b = spawn_receive_loop(provider_b.clone(), com_b.clone(), sessions_b.clone());
        tokio::task::yield_now().await;

        provider_a
            .send(&com_a, sessions_a.as_ref(), message(1))
            .await
            .unwrap();
        expect_payload(&mut rx_b, 1).await;

        // Desync: B holds keys that do not match A's, established past the handshake grace.
        let wrong = sessions_a
            .get(Endpoint::DesktopMain)
            .await
            .unwrap()
            .unwrap();
        sessions_b.save(Endpoint::DesktopMain, wrong).await.unwrap();
        age_session(&sessions_b, Endpoint::DesktopMain, 10).await;

        // The first frame is lost and resets both sides; the next ones must get through.
        provider_a
            .send(&com_a, sessions_a.as_ref(), message(2))
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while sessions_a
                .get(Endpoint::DesktopMain)
                .await
                .unwrap()
                .is_some()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("A should drop the session on CryptoInvalidated");
        provider_a
            .send(&com_a, sessions_a.as_ref(), message(3))
            .await
            .unwrap();
        expect_payload(&mut rx_b, 3).await;
    }

    /// A send held by [`GatedBackend`]: signals when reached, then waits to be opened.
    type Gate = (
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    );

    /// A backend whose next send waits for [`GatedBackend::open_after_next_send`]'s sender.
    #[derive(Clone)]
    struct GatedBackend {
        inner: TestTwoWayCommunicationBackend,
        gate: std::sync::Arc<std::sync::Mutex<Option<Gate>>>,
    }

    impl GatedBackend {
        fn new(inner: TestTwoWayCommunicationBackend) -> Self {
            Self {
                inner,
                gate: Default::default(),
            }
        }

        /// Holds the next send in flight until the returned sender fires. The returned receiver
        /// fires once the send is held.
        fn open_after_next_send(
            &self,
        ) -> (
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        ) {
            let (open, gate) = tokio::sync::oneshot::channel();
            let (held_tx, held) = tokio::sync::oneshot::channel();
            *self.gate.lock().expect("gate lock") = Some((held_tx, gate));
            (open, held)
        }
    }

    impl CommunicationBackend for GatedBackend {
        type SendError = ();
        type Receiver = <TestTwoWayCommunicationBackend as CommunicationBackend>::Receiver;

        async fn send(&self, message: OutgoingMessage) -> Result<(), Self::SendError> {
            let gate = self.gate.lock().expect("gate lock").take();
            if let Some((held, gate)) = gate {
                let _ = held.send(());
                let _ = gate.await;
            }
            self.inner.send(message).await
        }

        async fn subscribe(&self) -> Self::Receiver {
            self.inner.subscribe().await
        }
    }

    /// A send in flight while the peer re-handshakes must not overwrite the new session with the
    /// one it read before the handshake.
    #[tokio::test]
    async fn traffic_decrypts_after_rehandshake_during_send() {
        let (com_a, com_b) = TestTwoWayCommunicationBackend::new();
        let com_b = GatedBackend::new(com_b);
        let provider_a = std::sync::Arc::new(NoiseCryptoProvider::new());
        let provider_b = std::sync::Arc::new(NoiseCryptoProvider::new());
        let sessions_a = std::sync::Arc::new(InMemorySessionRepository::new(HashMap::new()));
        let sessions_b = std::sync::Arc::new(InMemorySessionRepository::new(HashMap::new()));

        let mut rx_a = spawn_receive_loop(provider_a.clone(), com_a.clone(), sessions_a.clone());
        let mut rx_b = spawn_receive_loop(provider_b.clone(), com_b.clone(), sessions_b.clone());
        tokio::task::yield_now().await;

        // Establish the session: A initiates.
        provider_a
            .send(&com_a, sessions_a.as_ref(), message(1))
            .await
            .unwrap();
        expect_payload(&mut rx_b, 1).await;

        // B starts a send and stalls in the transport, holding the session it read.
        let (open, held) = com_b.open_after_next_send();
        let send_b = {
            let (provider_b, com_b, sessions_b) =
                (provider_b.clone(), com_b.clone(), sessions_b.clone());
            tokio::spawn(async move {
                provider_b
                    .send(&com_b, sessions_b.as_ref(), message(2))
                    .await
                    .unwrap();
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), held)
            .await
            .expect("B's send should reach the transport")
            .unwrap();

        // Meanwhile A's session expires and A re-handshakes.
        age_session(
            &sessions_a,
            Endpoint::DesktopMain,
            super::REHANDSHAKE_INTERVAL_SECS + 1,
        )
        .await;
        provider_a
            .send(&com_a, sessions_a.as_ref(), message(3))
            .await
            .unwrap();

        // B's send completes.
        open.send(()).unwrap();
        send_b.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        while rx_a.try_recv().is_ok() {}
        while rx_b.try_recv().is_ok() {}

        // Both directions must decrypt on the re-handshaked session.
        provider_a
            .send(&com_a, sessions_a.as_ref(), message(4))
            .await
            .unwrap();
        expect_payload(&mut rx_b, 4).await;
        provider_b
            .send(&com_b, sessions_b.as_ref(), message(5))
            .await
            .unwrap();
        expect_payload(&mut rx_a, 5).await;
    }
}
