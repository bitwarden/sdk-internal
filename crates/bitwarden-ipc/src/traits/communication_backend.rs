use std::fmt::Debug;

use serde::{Deserialize, Serialize};

use crate::{
    broadcast::BroadcastGroup,
    endpoint::Endpoint,
    error::IpcErrorKind,
    message::{IncomingMessage, OutgoingMessage},
};

/// The platform's answer to "which endpoints are currently members of this [`BroadcastGroup`]?",
/// returned by [`CommunicationBackend::resolve`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[bitwarden_ffi::wasm_record]
pub enum BroadcastResolution {
    /// Deliver the message to each of these endpoints. An empty list is a valid answer: the group
    /// currently has no members, so nothing is sent.
    Endpoints(Vec<Endpoint>),
    /// Hand the message to this endpoint, which takes care of delivering it to the group.
    ///
    /// Reserved for hop-to-hop delivery. The IPC client does not support it yet and rejects the
    /// send without delivering anything.
    Delegate(Endpoint),
    /// The platform cannot resolve this group. The IPC client rejects the broadcast without
    /// delivering anything.
    Unsupported,
}

/// This trait defines the interface that will be used to send and receive messages over IPC.
/// It is up to the platform to implement this trait and any necessary thread synchronization and
/// broadcasting.
pub trait CommunicationBackend: Send + Sync + 'static {
    /// Error returned by [`send`](Self::send), classified via [`IpcErrorKind`].
    type SendError: Debug + Send + Sync + 'static + IpcErrorKind;
    /// Receiver type returned by [`subscribe`](Self::subscribe).
    type Receiver: CommunicationBackendReceiver;

    /// Send a message to the destination specified in the message. This function may be called
    /// from any thread at any time.
    ///
    /// Both recoverable and fatal errors may be returned, classified via
    /// [`IpcErrorKind::kind()`]. A recoverable error (e.g. a transient transport failure) is
    /// logged and the IPC client keeps running; a fatal error stops the client from processing any
    /// further messages. Ambiguous cases should be classified as recoverable.
    ///
    /// The implementation of this trait needs to guarantee that:
    ///     - Multiple concurrent receivers and senders can coexist.
    fn send(
        &self,
        message: OutgoingMessage,
    ) -> impl std::future::Future<Output = Result<(), Self::SendError>> + Send + Sync;

    /// Resolve a [`BroadcastGroup`] into the endpoints that are currently its members. Called by
    /// [`IpcClient::broadcast`](crate::IpcClient::broadcast), which rejects any resolved endpoint
    /// that falls outside the group.
    ///
    /// The default implementation returns [`BroadcastResolution::Unsupported`], so a backend has
    /// to opt in to broadcasting explicitly. Backends that track the connected members of a group
    /// should override this.
    fn resolve(
        &self,
        _group: &BroadcastGroup,
    ) -> impl std::future::Future<Output = BroadcastResolution> + Send + Sync {
        async { BroadcastResolution::Unsupported }
    }

    /// Subscribe to receive messages. This function will return a receiver that can be used to
    /// receive messages asynchronously.
    ///
    /// The implementation of this trait needs to guarantee that:
    ///     - Multiple concurrent receivers may be created.
    ///     - All concurrent receivers will receive the same messages.
    ///      - Multiple concurrent receivers and senders can coexist.
    fn subscribe(&self) -> impl std::future::Future<Output = Self::Receiver> + Send + Sync;
}

/// This trait defines the interface for receiving messages from the communication backend.
///
/// The implementation of this trait needs to guarantee that:
///     - The receiver buffers messages from the creation of the receiver until the first call to
///       receive().
///     - The receiver buffers messages between calls to receive().
pub trait CommunicationBackendReceiver: Send + Sync + 'static {
    /// Error returned by [`receive`](Self::receive), classified via [`IpcErrorKind`].
    type ReceiveError: Debug + Send + Sync + 'static + IpcErrorKind;

    /// Receive a message. This function will block asynchronously until a message is received.
    ///
    /// Both recoverable and fatal errors may be returned, classified via
    /// [`IpcErrorKind::kind()`]. A recoverable error (e.g. the receiver lagging) is logged and
    /// the IPC client's processing loop continues; a fatal error (e.g. the channel being closed)
    /// stops the loop. Ambiguous cases should be classified as recoverable.
    ///
    /// Do not call this function from multiple threads at the same time. Use the subscribe function
    /// to create one receiver per thread.
    fn receive(
        &self,
    ) -> impl std::future::Future<Output = Result<IncomingMessage, Self::ReceiveError>> + Send + Sync;
}

pub(crate) mod noop {
    use super::*;

    /// A no-op implementation of the `CommunicationBackend` trait.
    ///
    /// Sending discards messages silently and receiving blocks forever (the future never resolves).
    /// This is useful as a default backend for platforms that do not need IPC communication.
    pub struct NoopCommunicationBackend;

    /// Receiver for [`NoopCommunicationBackend`] that never yields a message.
    pub struct NoopCommunicationBackendReceiver;

    impl CommunicationBackend for NoopCommunicationBackend {
        type SendError = std::convert::Infallible;
        type Receiver = NoopCommunicationBackendReceiver;

        async fn send(&self, _message: OutgoingMessage) -> Result<(), Self::SendError> {
            Ok(())
        }

        async fn subscribe(&self) -> Self::Receiver {
            NoopCommunicationBackendReceiver
        }
    }

    impl CommunicationBackendReceiver for NoopCommunicationBackendReceiver {
        type ReceiveError = std::convert::Infallible;

        async fn receive(&self) -> Result<IncomingMessage, Self::ReceiveError> {
            std::future::pending().await
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) mod test_support {
    use std::sync::Arc;

    use tokio::sync::{
        Mutex, RwLock,
        broadcast::{self, Receiver, Sender},
    };

    use super::*;

    /// A test implementation of the `CommunicationBackend` trait. Provides methods to inject
    /// incoming messages and inspect outgoing messages.
    #[derive(Debug)]
    pub struct TestCommunicationBackend {
        outgoing_tx: Sender<OutgoingMessage>,
        outgoing_rx: Receiver<OutgoingMessage>,
        outgoing: Arc<RwLock<Vec<OutgoingMessage>>>,
        incoming_tx: Sender<IncomingMessage>,
        incoming_rx: Receiver<IncomingMessage>,
        resolution: Arc<RwLock<Option<BroadcastResolution>>>,
    }

    impl Clone for TestCommunicationBackend {
        fn clone(&self) -> Self {
            TestCommunicationBackend {
                outgoing_tx: self.outgoing_tx.clone(),
                outgoing_rx: self.outgoing_rx.resubscribe(),
                outgoing: self.outgoing.clone(),
                incoming_tx: self.incoming_tx.clone(),
                incoming_rx: self.incoming_rx.resubscribe(),
                resolution: self.resolution.clone(),
            }
        }
    }

    impl Default for TestCommunicationBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Receiver for [`TestCommunicationBackend`].
    #[derive(Debug)]
    pub struct TestCommunicationBackendReceiver(RwLock<Receiver<IncomingMessage>>);

    impl TestCommunicationBackend {
        /// Create a new test communication backend.
        pub fn new() -> Self {
            let (outgoing_tx, outgoing_rx) = broadcast::channel(10);
            let (incoming_tx, incoming_rx) = broadcast::channel(10);
            TestCommunicationBackend {
                outgoing_tx,
                outgoing_rx,
                outgoing: Arc::new(RwLock::new(Vec::new())),
                incoming_tx,
                incoming_rx,
                resolution: Arc::new(RwLock::new(None)),
            }
        }

        /// Make [`resolve`](CommunicationBackend::resolve) return `resolution` for every group.
        /// Until this is called, every group resolves to [`BroadcastResolution::Unsupported`],
        /// like the trait's default.
        pub async fn set_resolution(&self, resolution: BroadcastResolution) {
            *self.resolution.write().await = Some(resolution);
        }

        /// Inject a message as if it were received from a remote endpoint.
        pub fn push_incoming(&self, message: IncomingMessage) {
            self.incoming_tx
                .send(message)
                .expect("Failed to send incoming message");
        }

        /// Get a copy of all the outgoing messages that have been sent.
        pub async fn outgoing(&self) -> Vec<OutgoingMessage> {
            self.outgoing.read().await.clone()
        }

        /// Drain all outgoing messages, returning them and clearing the internal buffer.
        pub async fn drain_outgoing(&self) -> Vec<OutgoingMessage> {
            self.outgoing.write().await.drain(..).collect()
        }
    }

    impl CommunicationBackend for TestCommunicationBackend {
        type SendError = ();
        type Receiver = TestCommunicationBackendReceiver;

        async fn send(&self, message: OutgoingMessage) -> Result<(), Self::SendError> {
            self.outgoing.write().await.push(message);
            Ok(())
        }

        async fn resolve(&self, _group: &BroadcastGroup) -> BroadcastResolution {
            self.resolution
                .read()
                .await
                .clone()
                .unwrap_or(BroadcastResolution::Unsupported)
        }

        async fn subscribe(&self) -> Self::Receiver {
            TestCommunicationBackendReceiver(RwLock::new(self.incoming_rx.resubscribe()))
        }
    }

    impl CommunicationBackendReceiver for TestCommunicationBackendReceiver {
        type ReceiveError = ();

        async fn receive(&self) -> Result<IncomingMessage, Self::ReceiveError> {
            Ok(self
                .0
                .write()
                .await
                .recv()
                .await
                .expect("Failed to receive incoming message"))
        }
    }

    #[allow(unused)]
    #[derive(Clone)]
    pub struct TestTwoWayCommunicationBackend {
        outgoing: broadcast::Sender<OutgoingMessage>,
        receiver: TestTwoWayCommunicationBackendReceiver,
    }

    #[allow(unused)]
    #[derive(Clone)]
    pub struct TestTwoWayCommunicationBackendReceiver {
        incoming: Arc<Mutex<broadcast::Receiver<OutgoingMessage>>>,
    }

    impl CommunicationBackendReceiver for TestTwoWayCommunicationBackendReceiver {
        type ReceiveError = ();

        async fn receive(&self) -> Result<IncomingMessage, Self::ReceiveError> {
            let mut incoming = self.incoming.lock().await;
            let message = incoming
                .recv()
                .await
                .expect("Failed to receive incoming message");
            Ok(IncomingMessage {
                payload: message.payload,
                destination: message.destination,
                source: crate::endpoint::Source::DesktopMain,
                topic: message.topic,
            })
        }
    }

    impl TestTwoWayCommunicationBackend {
        #[allow(unused)]
        pub fn new() -> (Self, Self) {
            let (outgoing0, incoming0) = broadcast::channel(128);
            let (outgoing1, incoming1) = broadcast::channel(128);
            let one = TestTwoWayCommunicationBackend {
                outgoing: outgoing0,
                receiver: TestTwoWayCommunicationBackendReceiver {
                    incoming: Arc::new(Mutex::new(incoming1)),
                },
            };
            let two = TestTwoWayCommunicationBackend {
                outgoing: outgoing1,
                receiver: TestTwoWayCommunicationBackendReceiver {
                    incoming: Arc::new(Mutex::new(incoming0)),
                },
            };
            (one, two)
        }
    }

    impl CommunicationBackend for TestTwoWayCommunicationBackend {
        type SendError = ();
        type Receiver = TestTwoWayCommunicationBackendReceiver;

        async fn send(&self, message: OutgoingMessage) -> Result<(), Self::SendError> {
            self.outgoing
                .send(message)
                .expect("Failed to send outgoing message");
            Ok(())
        }

        async fn subscribe(&self) -> Self::Receiver {
            TestTwoWayCommunicationBackendReceiver {
                incoming: Arc::new(Mutex::new(
                    self.receiver.incoming.lock().await.resubscribe(),
                )),
            }
        }
    }
}

/// Two connected test backends whose messages wait in the receiving side's inbox until the test
/// delivers them one at a time, so tests can assert the exact order of every frame.
///
/// ```text
///   client A ── send ──► inbox B ── pump(B) ──► client B
///   client A ◄── pump(A) ── inbox A ◄── send ── client B
/// ```
#[cfg(test)]
pub(crate) mod pumped {
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use tokio::sync::{Mutex as AsyncMutex, broadcast, oneshot};

    use super::*;
    use crate::{endpoint::Source, error::ErrorKind};

    /// Fits every message delivered by a single `pump`.
    const DELIVERY_CAPACITY: usize = 16;

    /// One side of a [`PumpedNetwork`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub(crate) enum Side {
        /// Appears to its peer as [`Source::DesktopRenderer`].
        A,
        /// Appears to its peer as [`Source::DesktopMain`].
        B,
    }

    impl Side {
        /// The source this side's messages carry when they reach the peer.
        pub(crate) fn source(self) -> Source {
            match self {
                Side::A => Source::DesktopRenderer,
                Side::B => Source::DesktopMain,
            }
        }

        /// The endpoint the peer addresses this side with.
        pub(crate) fn endpoint(self) -> Endpoint {
            self.source().to_endpoint()
        }

        fn peer(self) -> Side {
            match self {
                Side::A => Side::B,
                Side::B => Side::A,
            }
        }

        fn index(self) -> usize {
            match self {
                Side::A => 0,
                Side::B => 1,
            }
        }
    }

    /// What the next send of a side does, set by the test before the send starts.
    enum NextSend {
        /// Waits until the test drops the matching sender, then delivers to the peer's inbox.
        Hold(oneshot::Receiver<()>),
        /// Fails with this kind, and the message is lost.
        Fail(ErrorKind),
    }

    /// One step on the wire, in the order the network saw it.
    #[derive(Clone, Debug)]
    pub(crate) enum WireEvent {
        /// `from`'s backend put `message` in its peer's inbox.
        Sent {
            from: Side,
            message: OutgoingMessage,
        },
        /// The test delivered `message` to `to`.
        Pumped { to: Side, message: OutgoingMessage },
    }

    /// The error a [`PumpedBackend`] send or receive fails with when the test asks for it.
    #[derive(Debug)]
    pub(crate) struct PumpedError(pub(crate) ErrorKind);

    impl IpcErrorKind for PumpedError {
        fn kind(&self) -> ErrorKind {
            self.0
        }
    }

    struct Shared {
        /// Messages sent to each side and not yet pumped.
        inboxes: Mutex<[VecDeque<OutgoingMessage>; 2]>,
        /// Hands a pumped message, or an injected receive error, to every current receiver of a
        /// side.
        delivery: [broadcast::Sender<Result<IncomingMessage, ErrorKind>>; 2],
        /// What each side's next sends do, oldest first. A send with no entry passes.
        next_sends: Mutex<[VecDeque<NextSend>; 2]>,
        /// Every message the backends sent and the test pumped, in order.
        wire: Mutex<Vec<WireEvent>>,
    }

    /// Controls delivery between the two backends returned by [`PumpedNetwork::new`].
    pub(crate) struct PumpedNetwork {
        shared: Arc<Shared>,
    }

    impl PumpedNetwork {
        /// Returns the controller and the backends for sides A and B.
        pub(crate) fn new() -> (Self, PumpedBackend, PumpedBackend) {
            let shared = Arc::new(Shared {
                inboxes: Mutex::new([VecDeque::new(), VecDeque::new()]),
                delivery: [
                    broadcast::channel(DELIVERY_CAPACITY).0,
                    broadcast::channel(DELIVERY_CAPACITY).0,
                ],
                next_sends: Mutex::new([VecDeque::new(), VecDeque::new()]),
                wire: Mutex::new(Vec::new()),
            });
            let backend = |side| PumpedBackend {
                side,
                shared: shared.clone(),
            };

            (
                PumpedNetwork {
                    shared: shared.clone(),
                },
                backend(Side::A),
                backend(Side::B),
            )
        }

        /// Delivers the oldest message in `to`'s inbox to every receiver of `to`, waits until
        /// every task is idle, and returns the message. Panics if the inbox is empty.
        ///
        /// Needs a runtime with a paused clock (`#[tokio::test(start_paused = true)]`): tokio
        /// only advances a paused clock once every task is idle, so the sleeps below return after
        /// the receivers handled the message and queued their replies.
        pub(crate) async fn pump(&self, to: Side) -> OutgoingMessage {
            settle().await;

            let message = self.shared.inboxes.lock().unwrap()[to.index()]
                .pop_front()
                .unwrap_or_else(|| panic!("inbox {to:?} is empty"));
            self.shared.wire.lock().unwrap().push(WireEvent::Pumped {
                to,
                message: message.clone(),
            });
            self.shared.delivery[to.index()]
                .send(Ok(IncomingMessage {
                    payload: message.payload.clone(),
                    destination: message.destination.clone(),
                    source: to.peer().source(),
                    topic: message.topic.clone(),
                }))
                .unwrap_or_else(|_| panic!("side {to:?} has no receiver"));

            settle().await;
            message
        }

        /// Makes the pending receive of every receiver of `to` fail with `kind`, and waits until
        /// every task is idle. Panics if `to` has no receiver.
        pub(crate) async fn fail_receive(&self, to: Side, kind: ErrorKind) {
            settle().await;
            self.shared.delivery[to.index()]
                .send(Err(kind))
                .unwrap_or_else(|_| panic!("side {to:?} has no receiver"));
            settle().await;
        }

        /// Puts `payload` at the end of `to`'s inbox, as if `to`'s peer had sent it. The wire log
        /// records it only when it is pumped.
        pub(crate) fn inject(&self, to: Side, payload: Vec<u8>) {
            self.shared.inboxes.lock().unwrap()[to.index()].push_back(OutgoingMessage {
                payload,
                destination: to.endpoint(),
                topic: None,
            });
        }

        /// Blocks the next send from `side` inside the backend until the returned sender drops.
        /// Later sends pass.
        pub(crate) fn hold_next_send(&self, side: Side) -> oneshot::Sender<()> {
            let (release, held) = oneshot::channel();
            self.next_send(side, NextSend::Hold(held));
            release
        }

        /// Makes the next send from `side` fail with `kind`. The message is lost. Later sends
        /// pass.
        pub(crate) fn fail_next_send(&self, side: Side, kind: ErrorKind) {
            self.next_send(side, NextSend::Fail(kind));
        }

        /// Queues `action` behind the actions already set for `side`'s next sends.
        fn next_send(&self, side: Side, action: NextSend) {
            self.shared.next_sends.lock().unwrap()[side.index()].push_back(action);
        }

        /// Returns how many messages wait in `to`'s inbox, after every task is idle.
        pub(crate) async fn queued(&self, to: Side) -> usize {
            settle().await;
            self.shared.inboxes.lock().unwrap()[to.index()].len()
        }

        /// Returns every message the backends sent and the test pumped so far, in order.
        pub(crate) fn wire(&self) -> Vec<WireEvent> {
            self.shared.wire.lock().unwrap().clone()
        }
    }

    /// Returns once every other task is idle. See [`PumpedNetwork::pump`].
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    /// One side's backend. Sends queue in the peer's inbox.
    pub(crate) struct PumpedBackend {
        side: Side,
        shared: Arc<Shared>,
    }

    impl CommunicationBackend for PumpedBackend {
        type SendError = PumpedError;
        type Receiver = PumpedReceiver;

        async fn send(&self, message: OutgoingMessage) -> Result<(), Self::SendError> {
            let next = self.shared.next_sends.lock().unwrap()[self.side.index()].pop_front();
            match next {
                Some(NextSend::Hold(held)) => {
                    let _ = held.await;
                }
                Some(NextSend::Fail(kind)) => return Err(PumpedError(kind)),
                None => {}
            }

            let peer = self.side.peer();
            assert_eq!(
                message.destination,
                peer.endpoint(),
                "side {:?} addressed an endpoint other than its peer",
                self.side
            );

            self.shared.wire.lock().unwrap().push(WireEvent::Sent {
                from: self.side,
                message: message.clone(),
            });
            self.shared.inboxes.lock().unwrap()[peer.index()].push_back(message);
            Ok(())
        }

        async fn subscribe(&self) -> Self::Receiver {
            PumpedReceiver(AsyncMutex::new(
                self.shared.delivery[self.side.index()].subscribe(),
            ))
        }
    }

    /// Receives the messages pumped to one side after it subscribed.
    pub(crate) struct PumpedReceiver(
        AsyncMutex<broadcast::Receiver<Result<IncomingMessage, ErrorKind>>>,
    );

    impl CommunicationBackendReceiver for PumpedReceiver {
        type ReceiveError = PumpedError;

        async fn receive(&self) -> Result<IncomingMessage, Self::ReceiveError> {
            self.0
                .lock()
                .await
                .recv()
                .await
                .expect("Failed to receive pumped message")
                .map_err(PumpedError)
        }
    }
}
