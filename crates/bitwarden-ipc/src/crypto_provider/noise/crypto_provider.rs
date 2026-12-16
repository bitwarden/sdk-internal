use std::{
    collections::{HashMap, hash_map},
    time::Duration,
};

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
        transport_state::{PersistentTransportState, TransportFrame},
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

    /// Resolves simultaneous handshakes with the same peer.
    handshakes: HandshakeTracker,
}

/// A handshake we initiated and have not completed.
///
/// Both peers may start a handshake at the same time, e.g. when both sessions expire together.
/// Each then receives the other's start frame. The handshake with the lower start frame wins on
/// both sides, so both keep keys from the same handshake:
///
/// ```text
/// A ── Start(a) ──▶ B
/// A ◀── Start(b) ── B        a < b
///
/// A ignores Start(b)         B answers Start(a), abandons its own handshake
/// A keeps the initiator      B keeps the responder session
/// ```
struct PendingHandshake {
    /// The start frame we sent.
    start: Vec<u8>,
    /// Passes the responder session to our handshake when the peer's start frame wins.
    superseded: tokio::sync::oneshot::Sender<NoiseCryptoProviderState>,
}

/// How a peer's start frame relates to our pending handshake with that peer.
enum Collision {
    /// No pending handshake with the peer.
    None,
    /// Our start frame is lower. The peer answers ours, so we ignore theirs.
    OursWins,
    /// The peer's start frame is lower. We answer it and pass the session to our handshake.
    TheirsWins(tokio::sync::oneshot::Sender<NoiseCryptoProviderState>),
}

/// Removes our pending handshake with a peer when dropped.
struct PendingGuard<'a> {
    tracker: &'a HandshakeTracker,
    peer: crate::endpoint::Endpoint,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.tracker.lock().remove(&self.peer);
    }
}

impl NoiseCryptoProvider {
    /// Creates a provider with no sessions established.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a provider that handles simultaneous handshakes like a released peer.
    #[cfg(test)]
    pub(super) fn released() -> Self {
        Self {
            handshakes: HandshakeTracker {
                released: true,
                ..HandshakeTracker::default()
            },
            ..Self::default()
        }
    }
}

/// Handshakes we initiated and have not completed, by peer.
#[derive(Default)]
struct HandshakeTracker {
    pending: std::sync::Mutex<HashMap<crate::endpoint::Endpoint, PendingHandshake>>,

    /// Skips the tie-break, as released peers do.
    #[cfg(test)]
    released: bool,
}

impl HandshakeTracker {
    /// Records our handshake with `peer` until the returned guard drops. The receiver yields the
    /// responder session if the peer's simultaneous handshake wins.
    fn track_own_handshake(
        &self,
        peer: &crate::endpoint::Endpoint,
        start: &HandshakeStartMessage,
    ) -> (
        PendingGuard<'_>,
        tokio::sync::oneshot::Receiver<NoiseCryptoProviderState>,
    ) {
        let (superseded, superseded_rx) = tokio::sync::oneshot::channel();
        self.lock().insert(
            peer.clone(),
            PendingHandshake {
                start: start.noise_frame.clone(),
                superseded,
            },
        );

        let guard = PendingGuard {
            tracker: self,
            peer: peer.clone(),
        };
        (guard, superseded_rx)
    }

    /// Resolves a peer's start frame against our pending handshake with that peer.
    fn collide(
        &self,
        peer: &crate::endpoint::Endpoint,
        start: &HandshakeStartMessage,
    ) -> Collision {
        #[cfg(test)]
        if self.released {
            return Collision::None;
        }

        let mut pending = self.lock();
        let hash_map::Entry::Occupied(ours) = pending.entry(peer.clone()) else {
            return Collision::None;
        };
        if ours.get().start < start.noise_frame {
            return Collision::OursWins;
        }
        Collision::TheirsWins(ours.remove().superseded)
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<crate::endpoint::Endpoint, PendingHandshake>> {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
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
        &self,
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
        let (_pending, mut superseded) =
            self.handshakes.track_own_handshake(&destination, &message);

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
        let crypto_state = timeout(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS), async {
            loop {
                let incoming = tokio::select! {
                    biased;
                    // The peer's simultaneous handshake won. See `PendingHandshake`.
                    Ok(crypto_state) = &mut superseded, if !superseded.is_terminated() => {
                        return Ok(crypto_state);
                    }
                    incoming = receiver.receive() => incoming
                        .map_err(|e| NoiseCryptoProviderError::TransportReceive { kind: e.kind() })?,
                };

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
                    return Ok(NoiseCryptoProviderState {
                        state: (&mut initiator).into(),
                    });
                }
            }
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
            self.perform_handshake(communication, sessions, destination.clone())
                .await?;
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
                    // Both peers may start a handshake at once. See `PendingHandshake`.
                    let superseded =
                        match self.handshakes.collide(&source_endpoint, &handshake_start) {
                            Collision::None => None,
                            Collision::OursWins => continue,
                            Collision::TheirsWins(superseded) => Some(superseded),
                        };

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
                    if let Some(superseded) = superseded {
                        // Our pending handshake saves the session.
                        let _ = superseded.send(crypto_state);
                        continue;
                    }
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

                    let payload = state.state.receive(&transport_frame);
                    let Ok(payload) = payload else {
                        info!("Failed to decrypt message from {:?}", message.source);
                        continue;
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
    use std::{
        collections::{HashMap, VecDeque},
        sync::{Arc, Mutex},
        time::Duration,
    };

    use tokio::sync::broadcast;

    use super::{Frame, HANDSHAKE_TIMEOUT_SECS, NoiseCryptoProviderState};
    use crate::{
        IpcClientImpl,
        crypto_provider::noise::crypto_provider::NoiseCryptoProvider,
        endpoint::{Endpoint, Source},
        ipc_client_trait::IpcClient,
        message::{IncomingMessage, OutgoingMessage},
        traits::{
            CommunicationBackend, CommunicationBackendReceiver, CryptoProvider,
            InMemorySessionRepository, TestTwoWayCommunicationBackend,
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

    /// Backend that holds sent frames until the test delivers them.
    #[derive(Clone)]
    struct Wire {
        /// Frames sent and not yet delivered, oldest first.
        sent: Arc<Mutex<VecDeque<Vec<u8>>>>,
        /// Frames delivered to this peer.
        delivered: broadcast::Sender<Vec<u8>>,
    }

    struct WireReceiver(tokio::sync::Mutex<broadcast::Receiver<Vec<u8>>>);

    impl CommunicationBackend for Wire {
        type SendError = ();
        type Receiver = WireReceiver;

        async fn send(&self, message: OutgoingMessage) -> Result<(), ()> {
            self.sent.lock().unwrap().push_back(message.payload);
            Ok(())
        }

        async fn subscribe(&self) -> WireReceiver {
            WireReceiver(tokio::sync::Mutex::new(self.delivered.subscribe()))
        }
    }

    impl CommunicationBackendReceiver for WireReceiver {
        type ReceiveError = ();

        async fn receive(&self) -> Result<IncomingMessage, ()> {
            let payload = self
                .0
                .lock()
                .await
                .recv()
                .await
                .expect("Wire should stay open");
            Ok(IncomingMessage {
                payload,
                destination: Endpoint::DesktopMain,
                source: Source::DesktopMain,
                topic: None,
            })
        }
    }

    /// A peer whose frames the test delivers by hand.
    #[derive(Clone)]
    struct Peer {
        provider: Arc<NoiseCryptoProvider>,
        wire: Wire,
        sessions: Arc<InMemorySessionRepository<NoiseCryptoProviderState>>,
        /// Payloads this peer decrypted.
        received: Arc<Mutex<Vec<u8>>>,
    }

    impl Peer {
        /// Starts a peer that decrypts every frame delivered to it.
        async fn start(provider: NoiseCryptoProvider) -> Self {
            let peer = Self {
                provider: Arc::new(provider),
                wire: Wire {
                    sent: Arc::default(),
                    delivered: broadcast::channel(16).0,
                },
                sessions: Arc::default(),
                received: Arc::default(),
            };

            let receiver = peer.wire.subscribe().await;
            let this = peer.clone();
            tokio::spawn(async move {
                loop {
                    let received = this
                        .provider
                        .receive(&receiver, &this.wire, &*this.sessions)
                        .await;
                    if let Ok(message) = received {
                        this.received.lock().unwrap().extend(message.payload);
                    }
                }
            });
            peer
        }

        /// Sends `payload` to the other peer in the background.
        fn send(&self, payload: u8) -> tokio::task::JoinHandle<()> {
            let this = self.clone();
            tokio::spawn(async move {
                let message = OutgoingMessage {
                    payload: vec![payload],
                    destination: Endpoint::DesktopMain,
                    topic: None,
                };
                let _ = this
                    .provider
                    .send(&this.wire, &*this.sessions, message)
                    .await;
            })
        }

        /// Delivers this peer's oldest sent frame to `to`. Returns whether there was one.
        fn deliver_to(&self, to: &Peer) -> bool {
            let Some(frame) = self.wire.sent.lock().unwrap().pop_front() else {
                return false;
            };
            let _ = to.wire.delivered.send(frame);
            true
        }

        /// The start frame of the handshake this peer sent first.
        fn start_frame(&self) -> Vec<u8> {
            let sent = self.wire.sent.lock().unwrap();
            let Ok(Frame::HandshakeStart(start)) = Frame::from_cbor(&sent[0]) else {
                panic!("Peer should have sent a handshake start");
            };
            start.noise_frame
        }
    }

    /// Runs spawned tasks until each waits for a frame or a timer.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    /// Delivers frames both ways until none are left.
    async fn flush(a: &Peer, b: &Peer) {
        loop {
            settle().await;
            let a_sent = a.deliver_to(b);
            let b_sent = b.deliver_to(a);
            if !a_sent && !b_sent {
                return;
            }
        }
    }

    /// Returns whether a message reaches the other peer in both directions.
    async fn connected(a: &Peer, b: &Peer) -> bool {
        const A_TO_B: u8 = 1;
        const B_TO_A: u8 = 2;

        let send = a.send(A_TO_B);
        flush(a, b).await;
        send.await.expect("Send task should not panic");

        let send = b.send(B_TO_A);
        flush(a, b).await;
        send.await.expect("Send task should not panic");

        b.received.lock().unwrap().contains(&A_TO_B) && a.received.lock().unwrap().contains(&B_TO_A)
    }

    /// The peer whose start frame is lower.
    #[derive(Clone, Copy, PartialEq)]
    enum Winner {
        A,
        B,
    }

    /// How `b`'s frames reach `a` after `b` reads `a`'s start frame.
    #[derive(Clone, Copy)]
    enum Arrival {
        /// `a` handles each frame before the next arrives.
        OneByOne,
        /// `b`'s start frame and its answer to `a` arrive together.
        Together,
    }

    /// Both peers start a handshake at once:
    ///
    /// ```text
    /// A ── Start(a) ──▶ B        B reads Start(a)
    /// A ◀── Start(b) ── B
    /// A ◀── Finish ──── B        if B answers Start(a)
    /// ```
    ///
    /// Retries with new keys until `winner`'s start frame is lower.
    async fn handshake_at_once(
        a: fn() -> NoiseCryptoProvider,
        b: fn() -> NoiseCryptoProvider,
        winner: Winner,
        arrival: Arrival,
    ) -> (Peer, Peer) {
        let (a, b) = loop {
            let (a, b) = (Peer::start(a()).await, Peer::start(b()).await);
            drop((a.send(0), b.send(0)));
            settle().await;

            let a_wins = a.start_frame() < b.start_frame();
            if a_wins == (winner == Winner::A) {
                break (a, b);
            }
        };

        a.deliver_to(&b);
        settle().await;
        while b.deliver_to(&a) {
            if let Arrival::OneByOne = arrival {
                settle().await;
            }
        }
        flush(&a, &b).await;

        // Lets a handshake nobody answers time out.
        tokio::time::sleep(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS + 1)).await;
        (a, b)
    }

    const WINNERS: [Winner; 2] = [Winner::A, Winner::B];
    const ARRIVALS: [Arrival; 2] = [Arrival::OneByOne, Arrival::Together];

    #[tokio::test(start_paused = true)]
    async fn connects_after_simultaneous_handshake() {
        for winner in WINNERS {
            for arrival in ARRIVALS {
                let (a, b) = handshake_at_once(
                    NoiseCryptoProvider::new,
                    NoiseCryptoProvider::new,
                    winner,
                    arrival,
                )
                .await;
                assert!(connected(&a, &b).await);
            }
        }
    }

    /// Repeats each scenario, as `tokio::select!` picks among ready branches at random.
    const ROUNDS: usize = 32;

    #[tokio::test(start_paused = true)]
    async fn connects_with_released_peer_after_simultaneous_handshake() {
        let current = NoiseCryptoProvider::new as fn() -> NoiseCryptoProvider;
        let released = NoiseCryptoProvider::released as fn() -> NoiseCryptoProvider;
        for (a, b) in [(current, released), (released, current)] {
            for winner in WINNERS {
                for arrival in ARRIVALS {
                    for _ in 0..ROUNDS {
                        let (a, b) = handshake_at_once(a, b, winner, arrival).await;
                        assert!(connected(&a, &b).await);
                    }
                }
            }
        }
    }

    /// Released peers keep mismatched sessions. Shows the scenario reaches the collision.
    #[tokio::test(start_paused = true)]
    async fn released_peers_disconnect_after_simultaneous_handshake() {
        let (a, b) = handshake_at_once(
            NoiseCryptoProvider::released,
            NoiseCryptoProvider::released,
            Winner::A,
            Arrival::OneByOne,
        )
        .await;
        assert!(!connected(&a, &b).await);
    }
}
