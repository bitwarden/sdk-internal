//! One peer's Noise session: a state machine for incoming frames, the handshake that runs as
//! initiator, and the transport I/O around them.

use std::{ops::Deref, time::Duration};

use bitwarden_threading::time::timeout;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard, mpsc, watch};
use tracing::{debug, error, info, warn};

use super::{
    crypto_provider::{Frame, NoiseCryptoProviderError},
    handshake::{
        CipherSuite, HandshakeFinishMessage, HandshakeInitiator, HandshakeResponder,
        HandshakeStartMessage,
    },
    transport_state::{ReceiveError, TransportState},
};
use crate::{
    endpoint::Endpoint,
    error::{ErrorKind, IpcErrorKind},
    message::OutgoingMessage,
    timeline::{self, Entry, Track},
    traits::CommunicationBackend,
};

/// Timeout for waiting for a handshake response from the remote peer.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(1);
/// Sending end of a pending handshake's inbox. The receive loop writes the peer's frames to it.
type InboxSend = mpsc::UnboundedSender<Frame>;
/// Receiving end of a pending handshake's inbox. [`PeerSessionHandle::perform_handshake`] reads
/// it.
type InboxRecv = mpsc::UnboundedReceiver<Frame>;

/// A peer's session.
///
/// ```text
///   Uninitialized ── send ──► Handshaking ── HandshakeFinish ──► Established
///         ▲                       │                                  │
///         ├── collision / timeout ┘                                  │
///         └────────── decrypt failure / CryptoInvalidated ───────────┘
///   Uninitialized or Established ── HandshakeStart ──► Established (responder)
/// ```
#[derive(Default)]
pub(super) enum PeerSession {
    /// No keys, and no handshake pending.
    #[default]
    Uninitialized,
    /// This device is performing a handshake as the initiator.
    Handshaking {
        /// Forwards every frame from the peer receive loop to the running handshake. Closed when
        /// the handshake's future is dropped; [`SessionGuard::fix_broken_state`] then resets the
        /// state.
        ///
        /// ```text
        ///   receive loop ── inbox_send ──► perform_handshake ──► Established / Uninitialized
        /// ```
        inbox_send: InboxSend,
        /// Closes when the handshake ends or its future is dropped, which wakes the sends waiting
        /// in [`PeerSessionHandle::establish_connection_if_necessary`].
        settled: watch::Receiver<()>,
    },
    /// Transport keys are established.
    Established(TransportState),
}

/// What to do after an incoming frame was applied.
enum Action {
    /// Nothing to send or deliver.
    None,
    /// Deliver the decrypted payload.
    Deliver(Vec<u8>),
    /// Reply with this frame.
    Reply(Frame),
}

impl PeerSession {
    /// Returns a receiver that wakes when a pending handshake ends.
    fn subscribe(&self) -> Option<watch::Receiver<()>> {
        match self {
            PeerSession::Handshaking { settled, .. } => Some(settled.clone()),
            _ => None,
        }
    }

    fn is_established(&self) -> bool {
        matches!(self, PeerSession::Established(_))
    }

    fn name(&self) -> &'static str {
        match self {
            PeerSession::Uninitialized => "Uninitialized",
            PeerSession::Handshaking { .. } => "Handshaking",
            PeerSession::Established(_) => "Established",
        }
    }
}

/// A peer's session behind a lock. Each call locks it.
///
/// The lock is held from encrypting until the transport send returns, and from applying an
/// incoming frame until its reply is sent, so the peer gets frames in order. A handshake
/// releases it while waiting for the peer.
///
/// [`CommunicationBackend::send`] must not wait on the receive loop: the receive loop waits for
/// this lock while a send to the same peer is in flight.
#[derive(Clone, Copy)]
pub(super) struct PeerSessionHandle<'a> {
    session: &'a AsyncMutex<PeerSession>,
    peer: &'a Endpoint,
}

impl<'a> PeerSessionHandle<'a> {
    pub(super) fn new(session: &'a AsyncMutex<PeerSession>, peer: &'a Endpoint) -> Self {
        Self { session, peer }
    }

    /// Handshakes as initiator unless a session is established. Waits for a pending handshake
    /// first.
    pub(super) async fn establish_connection_if_necessary<Com>(
        &self,
        communication: &Com,
    ) -> Result<(), NoiseCryptoProviderError>
    where
        Com: CommunicationBackend,
    {
        let mut session = self.acquire_lock().await;

        // Wait for a pending handshake. One whose send was dropped is reset by `acquire_lock`.
        while let Some(mut settled) = session.subscribe() {
            drop(session);
            let _ = timeout(HANDSHAKE_TIMEOUT, settled.changed()).await;
            session = self.acquire_lock().await;
        }

        if session.is_established() {
            return Ok(());
        }

        let _span = timeline::span(Track::Handshakes, timeline::Duration::Actual, || {
            handshake_entry("Initiator", self.peer)
        });
        self.perform_handshake(session, communication).await
    }

    /// Encrypts and sends `message`. Fails with
    /// [`NoiseCryptoProviderError::SessionReset`] if no session is established.
    pub(super) async fn send_transport_message<Com>(
        &self,
        communication: &Com,
        message: OutgoingMessage,
    ) -> Result<(), NoiseCryptoProviderError>
    where
        Com: CommunicationBackend,
    {
        self.acquire_lock()
            .await
            .send_transport_message(communication, self.peer, message)
            .await
    }

    /// Applies an incoming frame from the peer and sends its reply. Returns the payload to
    /// deliver.
    pub(super) async fn receive<Com>(
        &self,
        communication: &Com,
        frame: Frame,
    ) -> Result<Option<Vec<u8>>, NoiseCryptoProviderError>
    where
        Com: CommunicationBackend,
    {
        let _span = matches!(frame, Frame::HandshakeStart(_)).then(|| {
            timeline::span(Track::Handshakes, timeline::Duration::Actual, || {
                handshake_entry("Responder", self.peer)
            })
        });

        let mut session = self.acquire_lock().await;
        let reply = match session.receive(frame) {
            Action::None => return Ok(None),
            Action::Deliver(payload) => return Ok(Some(payload)),
            Action::Reply(reply) => reply,
        };

        // Sent under the lock, so a HandshakeFinish precedes this side's next transport frame.
        let finish = matches!(reply, Frame::HandshakeFinish(_));
        let Err(e) = write_frame_to_ipc(communication, self.peer, reply, None).await else {
            return Ok(None);
        };
        if finish {
            // The peer never got the keys.
            session.set_state(PeerSession::Uninitialized);
        }

        warn!("Failed to reply to {:?}: {:?}", self.peer, e);
        if matches!(e.kind(), ErrorKind::Fatal) {
            return Err(e);
        }
        Ok(None)
    }

    /// Locks the session and resets a pending handshake whose send was dropped.
    async fn acquire_lock(&self) -> SessionGuard<'a> {
        let mut session = SessionGuard(self.session.lock().await);
        session.fix_broken_state();
        session
    }

    /// Locks the session and replaces the state.
    async fn set_state(&self, next: PeerSession) {
        self.acquire_lock().await.set_state(next);
    }

    /// Runs a handshake as initiator, starting from `session`, which is not established.
    ///
    /// 1. Sets `Handshaking` and sends a HandshakeStart, holding the lock.
    /// 2. Releases the lock and reads the peer's frames from the inbox, for up to
    ///    [`HANDSHAKE_TIMEOUT`]:
    ///    - a HandshakeFinish that verifies sets `Established`;
    ///    - a HandshakeStart is a collision: sets `Uninitialized` and replies CryptoInvalidated;
    ///    - every other frame is ignored.
    /// 3. On timeout, sets `Uninitialized`.
    async fn perform_handshake<Com>(
        &self,
        mut session: SessionGuard<'a>,
        communication: &Com,
    ) -> Result<(), NoiseCryptoProviderError>
    where
        Com: CommunicationBackend,
    {
        let peer = self.peer;

        // 1. Set `Handshaking` and send the HandshakeStart. Holding the lock from the check that
        //    the session is not established keeps a second send from starting another handshake.
        debug!("Starting noise handshake with {peer:?}");
        let mut initiator = HandshakeInitiator::new(&CipherSuite::default());
        let start = initiator
            .write_start_message()
            .expect("Handshake start message should be buildable");

        let (inbox_send, mut inbox_recv): (InboxSend, InboxRecv) = mpsc::unbounded_channel();
        // Dropped with this future, which wakes waiting sends however the handshake ends.
        let (_settled, settled) = watch::channel(());
        session.set_state(PeerSession::Handshaking {
            inbox_send,
            settled,
        });

        if let Err(e) =
            write_frame_to_ipc(communication, peer, Frame::HandshakeStart(start), None).await
        {
            session.set_state(PeerSession::Uninitialized);
            return Err(e);
        }

        // The receive loop locks the session to forward the peer's frames to the inbox.
        drop(session);

        // 2. Read the peer's frames until the handshake ends. The receive loop sends them over the
        //    inbox channel.
        let wait = timeout(HANDSHAKE_TIMEOUT, async {
            while let Some(frame) = inbox_recv.recv().await {
                match frame {
                    // Both sides initiated at once. Reset, and make the peer reset too.
                    Frame::HandshakeStart(_) => {
                        info!("Handshake collision with {peer:?}, resetting session");
                        // Sent under the lock, so the peer resets before a waiting send's
                        // HandshakeStart.
                        let mut session = self.acquire_lock().await;
                        session.set_state(PeerSession::Uninitialized);
                        reply(communication, peer, Frame::CryptoInvalidated).await?;
                        return Err(NoiseCryptoProviderError::HandshakeAborted);
                    }
                    Frame::HandshakeFinish(finish) => {
                        // A Finish from an earlier, timed-out handshake does not verify.
                        if initiator.read_response_message(&finish).is_err() {
                            debug!("Unverifiable handshake finish from {peer:?}, ignoring");
                            continue;
                        }

                        self.set_state(PeerSession::Established(initiator.into_transport()))
                            .await;
                        info!("Noise handshake with {peer:?} completed, session established");
                        return Ok(());
                    }
                    // Frames from the peer's previous session.
                    Frame::TransportFrame(_) | Frame::CryptoInvalidated => continue,
                }
            }

            // The session was replaced, e.g. wiped.
            Err(NoiseCryptoProviderError::HandshakeAborted)
        });
        if let Ok(result) = wait.await {
            return result;
        }

        // 3. No HandshakeFinish in time. A closed inbox means the session was replaced, e.g. wiped;
        //    leave the new state.
        debug!("Noise handshake with {peer:?} timed out after {HANDSHAKE_TIMEOUT:?}");
        let mut session = self.acquire_lock().await;
        if inbox_recv.is_closed() {
            return Err(NoiseCryptoProviderError::HandshakeAborted);
        }
        session.set_state(PeerSession::Uninitialized);
        Err(NoiseCryptoProviderError::Timeout)
    }

    /// Returns whether a session is established. Panics if the session is locked.
    #[cfg(test)]
    pub(super) fn is_established(&self) -> bool {
        SessionGuard::try_lock(self.session)
            .expect("session is locked")
            .is_established()
    }

    /// Wipes the session, as a process reload does. Panics if the session is locked.
    #[cfg(test)]
    pub(super) fn wipe(&self) {
        SessionGuard::try_lock(self.session)
            .expect("session is locked")
            .set_state(PeerSession::Uninitialized);
    }
}

/// Exclusive access to a peer's session. The state changes only through
/// [`SessionGuard::set_state`]. Dropping it releases the lock.
struct SessionGuard<'a>(MutexGuard<'a, PeerSession>);

impl Deref for SessionGuard<'_> {
    type Target = PeerSession;

    fn deref(&self) -> &PeerSession {
        &self.0
    }
}

impl<'a> SessionGuard<'a> {
    /// Replaces the state.
    fn set_state(&mut self, next: PeerSession) {
        debug!("Session {} -> {}", self.0.name(), next.name());
        *self.0 = next;
    }

    /// Applies an incoming frame. While handshaking, the frame goes to the handshake.
    ///
    /// A frame the peer sends right after its HandshakeFinish can reach the inbox after the
    /// handshake ended, and is then lost. Delivery is not guaranteed.
    fn receive(&mut self, frame: Frame) -> Action {
        // A handshake whose send was dropped leaves `Handshaking` behind. Treat it as
        // `Uninitialized`, so the frame is not sent to an inbox nobody reads.
        self.fix_broken_state();

        // A pending handshake reads every frame from the peer, e.g. its HandshakeFinish.
        let frame = match &*self.0 {
            PeerSession::Handshaking { inbox_send, .. } => match inbox_send.send(frame) {
                Ok(()) => return Action::None,
                // The handshake's future was dropped after the check above.
                Err(mpsc::error::SendError(frame)) => {
                    self.set_state(PeerSession::Uninitialized);
                    frame
                }
            },
            _ => frame,
        };

        match frame {
            // The other side's crypto state is wiped. It wants to establish a new crypto session.
            Frame::HandshakeStart(start) => {
                let Some((state, finish)) = create_handshake_response(&start) else {
                    warn!("Invalid handshake start, ignoring");
                    return Action::None;
                };

                // Replaces any previous session.
                self.set_state(PeerSession::Established(state));
                Action::Reply(Frame::HandshakeFinish(finish))
            }
            // This should never happen. We should only get back a handshake finish if we are
            // handshaking. If this is not the case, restart the session to ensure stability.
            Frame::HandshakeFinish(_) => {
                info!("Unexpected handshake finish, resetting session");
                self.set_state(PeerSession::Uninitialized);
                Action::Reply(Frame::CryptoInvalidated)
            }
            Frame::TransportFrame(transport_frame) => {
                let PeerSession::Established(state) = &mut *self.0 else {
                    debug!("No session, waiting for handshake");
                    return Action::Reply(Frame::CryptoInvalidated);
                };

                match state.receive(&transport_frame) {
                    Ok(payload) => Action::Deliver(payload.as_ref().to_vec()),
                    Err(ReceiveError::NonceReplay) => Action::None,
                    // The peer's keys do not match ours. Both sides reset.
                    Err(ReceiveError::Decryption) => {
                        info!("Failed to decrypt message, resetting session");
                        self.set_state(PeerSession::Uninitialized);
                        Action::Reply(Frame::CryptoInvalidated)
                    }
                }
            }
            Frame::CryptoInvalidated => {
                info!("Session invalidated by peer");
                self.set_state(PeerSession::Uninitialized);
                Action::None
            }
        }
    }

    /// Encrypts `message` and sends it to `peer`. Hold the lock until this returns, so the peer
    /// gets frames in nonce order.
    async fn send_transport_message<Com>(
        &mut self,
        communication: &Com,
        peer: &Endpoint,
        message: OutgoingMessage,
    ) -> Result<(), NoiseCryptoProviderError>
    where
        Com: CommunicationBackend,
    {
        let PeerSession::Established(state) = &mut *self.0 else {
            return Err(NoiseCryptoProviderError::SessionReset);
        };
        let frame = state
            .send(message.payload.into())
            .map_err(|_| NoiseCryptoProviderError::DecryptionFailure)?;

        let sent = write_frame_to_ipc(
            communication,
            peer,
            Frame::TransportFrame(frame),
            message.topic,
        )
        .await;
        let Err(e) = sent else {
            return Ok(());
        };

        match e.kind() {
            ErrorKind::Fatal => {
                error!("{peer:?} fatal error sending message. Clearing cryptographic session.");
                self.set_state(PeerSession::Uninitialized);
                Err(e)
            }
            ErrorKind::Unreachable => {
                // A destination that went offline may have lost its session. Handshake again
                // when it is back, so its first message is not dropped.
                info!("{peer:?} is unreachable. Clearing cryptographic session.");
                self.set_state(PeerSession::Uninitialized);
                Err(e)
            }
            // Every other recoverable send failure is still surfaced.
            ErrorKind::Other => {
                error!("Recoverable error sending message to {peer:?}: {e:?}");
                Ok(())
            }
        }
    }

    /// Resets a handshake whose future was dropped.
    fn fix_broken_state(&mut self) {
        if matches!(&*self.0, PeerSession::Handshaking { inbox_send, .. } if inbox_send.is_closed())
        {
            self.set_state(PeerSession::Uninitialized);
        }
    }

    /// Locks `mutex` if no one else holds it.
    #[cfg(test)]
    fn try_lock(mutex: &'a AsyncMutex<PeerSession>) -> Option<Self> {
        Some(Self(mutex.try_lock().ok()?))
    }
}

/// Answers a HandshakeStart as responder. Returns the transport state and the HandshakeFinish.
fn create_handshake_response(
    start: &HandshakeStartMessage,
) -> Option<(TransportState, HandshakeFinishMessage)> {
    let mut responder = HandshakeResponder::new(&start.ciphersuite);
    responder.read_start_message(start).ok()?;
    let finish = responder.write_response_message().ok()?;
    Some((responder.into_transport(), finish))
}

/// Sends a control frame to `peer`. A failure is logged; a fatal one stops the client.
async fn reply<Com>(
    communication: &Com,
    peer: &Endpoint,
    frame: Frame,
) -> Result<(), NoiseCryptoProviderError>
where
    Com: CommunicationBackend,
{
    let Err(e) = write_frame_to_ipc(communication, peer, frame, None).await else {
        return Ok(());
    };

    warn!("Failed to reply to {:?}: {:?}", peer, e);
    if matches!(e.kind(), ErrorKind::Fatal) {
        return Err(e);
    }
    Ok(())
}

/// Sends `frame` to `peer`.
async fn write_frame_to_ipc<Com>(
    communication: &Com,
    peer: &Endpoint,
    frame: Frame,
    topic: Option<String>,
) -> Result<(), NoiseCryptoProviderError>
where
    Com: CommunicationBackend,
{
    communication
        .send(OutgoingMessage {
            payload: frame.to_cbor(),
            destination: peer.clone(),
            topic,
        })
        .await
        .map_err(transport_send_error)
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

/// Timeline entry for a handshake, e.g. "Noise handshake" as "Initiator" with "DesktopMain".
fn handshake_entry(role: &str, peer: &Endpoint) -> Entry {
    Entry {
        name: "Noise handshake".to_owned(),
        properties: vec![("Role", role.to_owned()), ("Peer", format!("{peer:?}"))],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto_provider::noise::transport_state::TransportFrame, traits::TestCommunicationBackend,
    };

    /// Returns two locked sessions sharing keys, the first as initiator. Their mutexes are leaked
    /// to outlive the test.
    fn create_connected_sessions() -> (SessionGuard<'static>, SessionGuard<'static>) {
        let mut initiator = HandshakeInitiator::new(&CipherSuite::default());
        let start = initiator.write_start_message().unwrap();

        let mut b = SessionGuard::try_lock(Box::leak(Box::new(AsyncMutex::new(
            PeerSession::Uninitialized,
        ))))
        .unwrap();
        let Action::Reply(Frame::HandshakeFinish(finish)) = b.receive(Frame::HandshakeStart(start))
        else {
            panic!("expected HandshakeFinish");
        };
        initiator.read_response_message(&finish).unwrap();
        let a = SessionGuard::try_lock(Box::leak(Box::new(AsyncMutex::new(
            PeerSession::Established(initiator.into_transport()),
        ))))
        .unwrap();
        (a, b)
    }

    /// Encrypts `byte` with `session`'s keys.
    fn seal(session: &mut SessionGuard, byte: u8) -> Frame {
        let PeerSession::Established(state) = &mut *session.0 else {
            panic!("expected an established session");
        };
        Frame::TransportFrame(state.send(vec![byte].into()).unwrap())
    }

    fn create_undecryptable_frame() -> Frame {
        Frame::TransportFrame(TransportFrame {
            payload: serde_bytes::ByteBuf::from(vec![0u8; 32]),
            nonce: 1,
        })
    }

    fn create_handshaking_session() -> (SessionGuard<'static>, InboxRecv) {
        let (inbox_send, inbox_recv) = mpsc::unbounded_channel();
        let state = PeerSession::Handshaking {
            inbox_send,
            settled: watch::channel(()).1,
        };
        let session = SessionGuard::try_lock(Box::leak(Box::new(AsyncMutex::new(state)))).unwrap();
        (session, inbox_recv)
    }

    #[test]
    fn responder_establishes() {
        let (mut a, mut b) = create_connected_sessions();

        assert!(b.is_established());
        let frame = seal(&mut a, 7);
        assert!(matches!(b.receive(frame), Action::Deliver(p) if p == vec![7]));
    }

    #[test]
    fn handshaking_forwards_frames() {
        let (mut a, mut inbox_recv) = create_handshaking_session();

        assert!(matches!(
            a.receive(create_undecryptable_frame()),
            Action::None
        ));
        assert!(matches!(
            inbox_recv.try_recv(),
            Ok(Frame::TransportFrame(_))
        ));
        assert!(matches!(*a, PeerSession::Handshaking { .. }));
    }

    /// A send whose caller gives up mid-handshake, e.g. on its own timeout, drops the handshake's
    /// future and leaves `Handshaking` behind. The next send starts a new handshake at once instead
    /// of waiting on the abandoned one.
    #[tokio::test(start_paused = true)]
    async fn dropped_handshake_resets() {
        let backend = TestCommunicationBackend::new();
        let session = AsyncMutex::new(PeerSession::Uninitialized);
        let peer = Endpoint::DesktopMain;
        let handle = PeerSessionHandle::new(&session, &peer);
        let caller_timeout = Duration::from_millis(10);

        // No peer answers. The caller times out, which drops the handshake's future.
        let abandoned = tokio::time::timeout(
            caller_timeout,
            handle.establish_connection_if_necessary(&backend),
        )
        .await;
        assert!(abandoned.is_err());
        assert!(matches!(
            *SessionGuard::try_lock(&session).unwrap(),
            PeerSession::Handshaking { .. }
        ));

        // The next send sends its own HandshakeStart within the caller's timeout, well before
        // the abandoned handshake would have timed out.
        let retry = tokio::time::timeout(
            caller_timeout,
            handle.establish_connection_if_necessary(&backend),
        )
        .await;
        assert!(retry.is_err(), "no peer answers");

        let starts = backend
            .outgoing()
            .await
            .iter()
            .filter(|m| matches!(Frame::from_cbor(&m.payload), Ok(Frame::HandshakeStart(_))))
            .count();
        assert_eq!(starts, 2, "the retry must start its own handshake");
    }

    #[test]
    fn decrypt_failure_resets() {
        let (_, mut b) = create_connected_sessions();

        assert!(matches!(
            b.receive(create_undecryptable_frame()),
            Action::Reply(Frame::CryptoInvalidated)
        ));
        assert!(matches!(*b, PeerSession::Uninitialized));
    }

    #[test]
    fn replay_is_dropped() {
        let (mut a, mut b) = create_connected_sessions();

        let Frame::TransportFrame(frame) = seal(&mut a, 1) else {
            unreachable!();
        };
        b.receive(Frame::TransportFrame(frame.clone()));
        assert!(matches!(
            b.receive(Frame::TransportFrame(frame)),
            Action::None
        ));
        assert!(b.is_established());
    }

    #[test]
    fn no_session_invalidates() {
        let mut b = SessionGuard::try_lock(Box::leak(Box::new(AsyncMutex::new(
            PeerSession::Uninitialized,
        ))))
        .unwrap();
        assert!(matches!(
            b.receive(create_undecryptable_frame()),
            Action::Reply(Frame::CryptoInvalidated)
        ));
    }

    #[test]
    fn unexpected_finish_resets() {
        let (_, mut b) = create_connected_sessions();
        let mut initiator = HandshakeInitiator::new(&CipherSuite::default());
        let start = initiator.write_start_message().unwrap();
        let (_, finish) = create_handshake_response(&start).unwrap();

        assert!(matches!(
            b.receive(Frame::HandshakeFinish(finish)),
            Action::Reply(Frame::CryptoInvalidated)
        ));
        assert!(matches!(*b, PeerSession::Uninitialized));
    }

    #[test]
    fn invalidated_resets() {
        let (mut a, _) = create_connected_sessions();

        assert!(matches!(a.receive(Frame::CryptoInvalidated), Action::None));
        assert!(matches!(*a, PeerSession::Uninitialized));
    }
}
