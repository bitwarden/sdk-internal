//! The IPC client without I/O: one state value and [`ClientCore::handle`].
//!
//! The core holds one crypto provider per peer, behind [`CryptoProvider`], and everything the
//! client decides: whether it runs, which peer a frame belongs to, how a payload is split into
//! fragments and put back together, which incoming messages go to the RPC handlers, and how the
//! sends of a broadcast follow each other. The [driver](super::driver) owns the backend, the tasks, and
//! the timers. It feeds each [`CoreEvent`] in and performs the [`CoreAction`]s that come out.
//!
//! ```text
//!   API calls ────────┐
//!   received frames ──┼──► ClientCore::handle ──► actions ──┬──► writes to the backend
//!   write results ────┤        │                            ├──► messages for subscriptions
//!   fired timers ─────┘        ▼                            ├──► RPC requests for handlers
//!                     one CryptoProvider per peer          ├──► API call results
//!                                                           └──► timers to start
//! ```
//!
//! The core never reads a clock. Time enters only as a fired timer, and every timer has an id, so
//! the state is plain data: two cores that saw the same events are equal, and a model checker can
//! compare and hash them.

use std::{
    cell::Cell,
    collections::{BTreeMap, VecDeque},
    time::Duration,
};

use crate::{
    actor_spike::traits::crypto_provider::{
        CryptoAction, CryptoEvent, CryptoProvider, Message, SendError as CryptoError, SendId,
    },
    broadcast::EndpointSendResult,
    endpoint::{Endpoint, Source},
    error::{ErrorKind, SendError},
    fragmentation::{Fragments, REASSEMBLY_IDLE_TIMEOUT, REASSEMBLY_TIMEOUT, ReassemblyBuffer},
    message::{IncomingMessage, OutgoingMessage},
    rpc::request_message::RPC_REQUEST_PAYLOAD_TYPE_NAME,
};

/// Identifies one API call (a send or a broadcast). The driver completes the call with the same
/// id.
pub(crate) type CallId = u64;
/// Identifies one write to the backend. The driver reports its result with the same id.
pub(crate) type WriteId = u64;
/// Identifies one start of a timer. Restarting or cancelling a timer leaves its old id behind, so
/// a timer that fires with an old id was restarted or cancelled since, and the core ignores it.
pub(crate) type TimerId = u64;

/// A timer of the client. `T` is the crypto provider's timer type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ClientTimer<T> {
    /// A timer of the crypto provider of `peer`.
    Peer { peer: Endpoint, timer: T },
    /// A timer of an incomplete message. When it fires, the message is discarded.
    Reassembly(ReassemblyTimeout),
}

/// Something that happened to the client. `T` is the crypto provider's timer type.
pub(crate) enum CoreEvent<T> {
    /// The app started the client.
    Start,
    /// The app stopped the client, or its cancellation token fired.
    Stop,
    /// The app sends a message.
    Send {
        call: CallId,
        message: OutgoingMessage,
    },
    /// The app broadcasts a payload. The driver already resolved the group into `endpoints`.
    Broadcast {
        call: CallId,
        endpoints: Vec<Endpoint>,
        payload: Vec<u8>,
        topic: Option<String>,
    },
    /// The backend received a frame.
    Received(IncomingMessage),
    /// The backend failed to receive.
    ReceiveFailed(ErrorKind),
    /// A write completed. On failure, the kind of the backend's error.
    WriteCompleted {
        write: WriteId,
        result: Result<(), ErrorKind>,
    },
    /// A timer that the core started fired.
    TimerFired { timer: ClientTimer<T>, id: TimerId },
}

/// Which of its two timers discards an incomplete message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ReassemblyTimeout {
    /// From the first fragment of a message (`REASSEMBLY_TIMEOUT`).
    Total,
    /// From the latest fragment of a message (`REASSEMBLY_IDLE_TIMEOUT`).
    Idle,
}

/// Something the driver must do for the core.
#[derive(Debug)]
pub(crate) enum CoreAction<T> {
    /// Write the message to the backend, after all earlier writes, and report the result as
    /// [`CoreEvent::WriteCompleted`].
    Write {
        write: WriteId,
        message: OutgoingMessage,
    },
    /// Give the message to every subscription.
    Deliver(IncomingMessage),
    /// Give the RPC request to the handler registry. The driver sends the response as a new send.
    RunHandler(IncomingMessage),
    CompleteSend {
        call: CallId,
        result: Result<(), SendError>,
    },
    CompleteBroadcast {
        call: CallId,
        results: Vec<EndpointSendResult>,
    },
    /// Start `timer`, and report it as [`CoreEvent::TimerFired`] with the same id once `after`
    /// has passed. The driver need not cancel timers: the core ignores one that fires with an old
    /// id.
    StartTimer {
        timer: ClientTimer<T>,
        id: TimerId,
        after: Duration,
    },
    /// The client stopped: stop receiving, and end the subscriptions.
    Stopped,
}

type Actions<Crypto> = Vec<CoreAction<<Crypto as CryptoProvider>::Timer>>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ClientCore<Crypto: CryptoProvider> {
    new_provider: ProviderFactory<Crypto>,
    /// The payload limit of the crypto provider. All peers of a client use the same kind of
    /// crypto provider.
    max_payload_len: usize,
    running: bool,
    peers: PeerList<Crypto>,
    calls: BTreeMap<CallId, Call>,
    /// The writes the driver has not completed, with the peer and the crypto provider's tag.
    writes: BTreeMap<WriteId, (Endpoint, Crypto::WriteTag)>,
    next_write: WriteId,
    next_timer: TimerId,
    /// The id of the next message that needs fragments.
    next_message_id: u64,
    reassembly: ReassemblyBuffer<ReassemblyTimers>,
}

/// Creates the crypto provider for a new peer. It is fixed for the life of a client, so it does not
/// take part in comparing or hashing a core.
struct ProviderFactory<Crypto>(fn() -> Crypto);

impl<Crypto> Clone for ProviderFactory<Crypto> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<Crypto> Copy for ProviderFactory<Crypto> {}
impl<Crypto> PartialEq for ProviderFactory<Crypto> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl<Crypto> Eq for ProviderFactory<Crypto> {}
impl<Crypto> std::hash::Hash for ProviderFactory<Crypto> {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}
impl<Crypto> std::fmt::Debug for ProviderFactory<Crypto> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProviderFactory")
    }
}

/// The timers of an incomplete message. Either one firing discards the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ReassemblyTimers {
    total: TimerId,
    idle: TimerId,
}

/// The peers in the order they first appeared. `Endpoint` has no order, and a client has few
/// peers, so a list keeps the state comparable and hashable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PeerList<Crypto: CryptoProvider>(Vec<(Endpoint, Peer<Crypto>)>);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Peer<Crypto: CryptoProvider> {
    crypto: Crypto,
    next_send_id: SendId,
    /// The API call that each of the crypto provider's pending sends belongs to.
    calls: BTreeMap<SendId, CallId>,
    /// The id of each running timer of the peer's crypto provider.
    running_timers: BTreeMap<Crypto::Timer, TimerId>,
    /// The source and destination of the last frame from this peer. A message that the crypto
    /// provider delivers later, for example after a handshake, carries them.
    last_received: Option<(Source, Endpoint)>,
    /// The kind of the last failed write. The crypto provider reports only that a write failed;
    /// the core needs the kind to complete the send with the right error.
    last_write_error: Option<WriteFailure>,
}

/// [`ErrorKind`], with the derives the core's state needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum WriteFailure {
    Fatal,
    Unreachable,
    Other,
}

impl From<ErrorKind> for WriteFailure {
    fn from(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::Fatal => WriteFailure::Fatal,
            ErrorKind::Unreachable => WriteFailure::Unreachable,
            ErrorKind::Other => WriteFailure::Other,
        }
    }
}

/// [`OutgoingMessage`], with the derives the core's state needs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PendingMessage {
    payload: Vec<u8>,
    destination: Endpoint,
    topic: Option<String>,
}

impl From<OutgoingMessage> for PendingMessage {
    fn from(message: OutgoingMessage) -> Self {
        Self {
            payload: message.payload,
            destination: message.destination,
            topic: message.topic,
        }
    }
}

impl From<PendingMessage> for OutgoingMessage {
    fn from(message: PendingMessage) -> Self {
        Self {
            payload: message.payload,
            destination: message.destination,
            topic: message.topic,
        }
    }
}

/// [`SendError`], with the derives the core's state needs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CallError {
    Unreachable,
    Other(String),
}

impl From<CallError> for SendError {
    fn from(error: CallError) -> Self {
        match error {
            CallError::Unreachable => SendError::Unreachable,
            CallError::Other(message) => SendError::Other(message),
        }
    }
}

/// An API call in progress: the messages still to send, one destination at a time, and the
/// results so far.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Call {
    is_broadcast: bool,
    /// The messages for the destinations that have not started.
    waiting: VecDeque<PendingMessage>,
    /// The destination being sent to, and the fragments of its message that have not been sent.
    current: Option<(Endpoint, VecDeque<PendingMessage>)>,
    results: Vec<(Endpoint, Result<(), CallError>)>,
    /// A fatal error ended the call. The destinations after it are not tried.
    fatal: bool,
}

impl<Crypto: CryptoProvider> ClientCore<Crypto> {
    /// `first_message_id` is the id of the first fragmented message. A driver picks it at random,
    /// so that a restarted client does not reuse the ids of the client before it.
    pub(crate) fn new(new_provider: fn() -> Crypto, first_message_id: u64) -> Self {
        Self {
            new_provider: ProviderFactory(new_provider),
            max_payload_len: new_provider().max_payload_len(),
            running: false,
            peers: PeerList(Vec::new()),
            calls: BTreeMap::new(),
            writes: BTreeMap::new(),
            next_write: 0,
            next_timer: 0,
            next_message_id: first_message_id,
            reassembly: ReassemblyBuffer::default(),
        }
    }

    pub(crate) fn is_running(&self) -> bool {
        self.running
    }

    /// The source and message id of each incomplete message.
    #[cfg(test)]
    pub(crate) fn incomplete_messages(&self) -> Vec<(Source, u64)> {
        self.reassembly.incomplete()
    }

    /// The crypto provider for `peer`, if the client has one.
    pub(crate) fn crypto_provider(&self, peer: &Endpoint) -> Option<&Crypto> {
        self.peers
            .0
            .iter()
            .find(|(endpoint, _)| endpoint == peer)
            .map(|(_, peer)| &peer.crypto)
    }

    /// Applies `event` and returns what the driver must do, in order.
    pub(crate) fn handle(&mut self, event: CoreEvent<Crypto::Timer>) -> Actions<Crypto> {
        let mut actions = Vec::new();
        match event {
            CoreEvent::Start => self.running = true,
            CoreEvent::Stop => self.stop(&mut actions),
            CoreEvent::Send { call, message } => {
                self.start_call(call, false, VecDeque::from([message.into()]), &mut actions)
            }
            CoreEvent::Broadcast {
                call,
                endpoints,
                payload,
                topic,
            } => {
                let messages = endpoints
                    .into_iter()
                    .map(|destination| PendingMessage {
                        payload: payload.clone(),
                        destination,
                        topic: topic.clone(),
                    })
                    .collect();
                self.start_call(call, true, messages, &mut actions)
            }
            CoreEvent::Received(message) => self.on_received(message, &mut actions),
            CoreEvent::ReceiveFailed(ErrorKind::Fatal) => self.stop(&mut actions),
            // A recoverable receive error only loses that frame.
            CoreEvent::ReceiveFailed(_) => {}
            CoreEvent::WriteCompleted { write, result } => {
                self.on_write_completed(write, result, &mut actions)
            }
            CoreEvent::TimerFired {
                timer: ClientTimer::Peer { peer, timer },
                id,
            } => {
                let Some(state) = self.peers.get_mut(&peer) else {
                    return actions;
                };
                if state.running_timers.get(&timer) == Some(&id) {
                    state.running_timers.remove(&timer);
                    let crypto_actions = state.crypto.handle(CryptoEvent::TimerFired(timer));
                    self.perform(&peer, crypto_actions, &mut actions);
                }
            }
            CoreEvent::TimerFired {
                timer: ClientTimer::Reassembly(_),
                id,
            } => self
                .reassembly
                .retain(|timers| timers.total != id && timers.idle != id),
        }
        actions
    }

    /// Stops the client. Every crypto provider fails the sends that wait. Writes already asked for
    /// still complete.
    fn stop(&mut self, actions: &mut Actions<Crypto>) {
        if !self.running {
            return;
        }
        self.running = false;
        let peers: Vec<_> = self.peers.0.iter().map(|(peer, _)| peer.clone()).collect();
        for peer in peers {
            let crypto_actions = self.peer(&peer).crypto.handle(CryptoEvent::Stop);
            self.perform(&peer, crypto_actions, actions);
        }
        actions.push(CoreAction::Stopped);
    }

    /// A frame from a peer goes to that peer's crypto provider. A frame after the client stopped is
    /// dropped: the client has one receive path, and it ends with the client.
    fn on_received(&mut self, message: IncomingMessage, actions: &mut Actions<Crypto>) {
        if !self.running {
            return;
        }
        let peer: Endpoint = message.source.clone().into();
        let state = self.peer(&peer);
        state.last_received = Some((message.source, message.destination));
        let crypto_actions = state.crypto.handle(CryptoEvent::Received(Message::new(
            message.payload,
            message.topic,
        )));
        self.perform(&peer, crypto_actions, actions);
    }

    fn on_write_completed(
        &mut self,
        write: WriteId,
        result: Result<(), ErrorKind>,
        actions: &mut Actions<Crypto>,
    ) {
        let Some((peer, tag)) = self.writes.remove(&write) else {
            return;
        };
        let state = self.peer(&peer);
        state.last_write_error = result.err().map(WriteFailure::from);
        let crypto_actions = state.crypto.handle(CryptoEvent::WriteCompleted {
            tag,
            ok: result.is_ok(),
        });
        self.perform(&peer, crypto_actions, actions);
        // A fatal backend error stops the client, as it does for every other client.
        if result == Err(ErrorKind::Fatal) {
            self.stop(actions);
        }
    }

    /// Performs the actions of `peer`'s crypto provider that concern the core, and turns the rest
    /// into actions for the driver.
    fn perform(
        &mut self,
        peer: &Endpoint,
        crypto_actions: Vec<CryptoAction<Crypto::WriteTag, Crypto::Timer>>,
        actions: &mut Actions<Crypto>,
    ) {
        for action in crypto_actions {
            match action {
                CryptoAction::Write { frame, tag } => {
                    self.next_write += 1;
                    self.writes.insert(self.next_write, (peer.clone(), tag));
                    actions.push(CoreAction::Write {
                        write: self.next_write,
                        message: OutgoingMessage {
                            payload: frame.payload,
                            destination: peer.clone(),
                            topic: frame.topic,
                        },
                    });
                }
                CryptoAction::Deliver(message) => self.deliver(peer, message, actions),
                CryptoAction::CompleteSend { id, result } => {
                    let state = self.peer(peer);
                    let Some(call) = state.calls.remove(&id) else {
                        continue;
                    };
                    let fatal = state.last_write_error == Some(WriteFailure::Fatal);
                    let result = result.map_err(|error| call_error(error, state));
                    self.on_fragment_sent(call, result, fatal, actions);
                }
                CryptoAction::StartTimer { timer, after } => {
                    let id = self.new_timer();
                    self.peer(peer).running_timers.insert(timer.clone(), id);
                    actions.push(CoreAction::StartTimer {
                        timer: ClientTimer::Peer {
                            peer: peer.clone(),
                            timer,
                        },
                        id,
                        after,
                    });
                }
                CryptoAction::CancelTimer(timer) => {
                    self.peer(peer).running_timers.remove(&timer);
                }
            }
        }
    }

    /// Puts fragments back together, and sends RPC requests to the handlers and everything else
    /// to the subscriptions.
    fn deliver(&mut self, peer: &Endpoint, message: Message, actions: &mut Actions<Crypto>) {
        let (source, destination) = self
            .peer(peer)
            .last_received
            .clone()
            .expect("a crypto provider delivers only after it received a frame");
        let incoming = IncomingMessage {
            payload: message.payload,
            destination,
            source,
            topic: message.topic,
        };

        // Ids for the timers of an incomplete message, taken only if a timer starts.
        let (total, idle) = (self.next_timer + 1, self.next_timer + 2);
        let started = Cell::new(false);
        let received = Cell::new(false);
        let complete = self.reassembly.process(
            incoming,
            // Messages expire only through their timers.
            |_| true,
            || {
                started.set(true);
                ReassemblyTimers { total, idle }
            },
            |timers| {
                received.set(true);
                timers.idle = idle;
            },
        );
        let Some(incoming) = complete else {
            if received.get() {
                self.next_timer += 2;
            }
            if started.get() {
                actions.push(CoreAction::StartTimer {
                    timer: ClientTimer::Reassembly(ReassemblyTimeout::Total),
                    id: total,
                    after: REASSEMBLY_TIMEOUT,
                });
            }
            if received.get() {
                actions.push(CoreAction::StartTimer {
                    timer: ClientTimer::Reassembly(ReassemblyTimeout::Idle),
                    id: idle,
                    after: REASSEMBLY_IDLE_TIMEOUT,
                });
            }
            return;
        };
        if incoming.topic.as_deref() == Some(RPC_REQUEST_PAYLOAD_TYPE_NAME) {
            actions.push(CoreAction::RunHandler(incoming));
        } else {
            actions.push(CoreAction::Deliver(incoming));
        }
    }

    fn start_call(
        &mut self,
        call: CallId,
        is_broadcast: bool,
        waiting: VecDeque<PendingMessage>,
        actions: &mut Actions<Crypto>,
    ) {
        self.calls.insert(
            call,
            Call {
                is_broadcast,
                waiting,
                current: None,
                results: Vec::new(),
                fatal: false,
            },
        );
        self.next_destination(call, actions);
    }

    /// Starts the call's next destination: splits its message and sends the first fragment. If no
    /// destination is left, or a fatal error ended the call, completes the call.
    fn next_destination(&mut self, call_id: CallId, actions: &mut Actions<Crypto>) {
        loop {
            let call = self.calls.get_mut(&call_id).expect("the call exists");
            let next = if call.fatal {
                None
            } else {
                call.waiting.pop_front()
            };
            let Some(message) = next else {
                let call = self.calls.remove(&call_id).expect("the call exists");
                actions.push(complete(call_id, call));
                return;
            };
            let destination = message.destination.clone();
            let split = Fragments::split_with_message_id(
                message.into(),
                self.max_payload_len,
                self.next_message_id,
            );
            match split {
                Ok(fragments) => {
                    let fragments: VecDeque<PendingMessage> =
                        fragments.map(PendingMessage::from).collect();
                    if fragments.len() > 1 {
                        self.next_message_id = self.next_message_id.wrapping_add(1);
                    }
                    let call = self.calls.get_mut(&call_id).expect("the call exists");
                    call.current = Some((destination, fragments));
                    return self.next_fragment(call_id, actions);
                }
                // A message that cannot be split fails only its own destination.
                Err(error) => call_result(
                    &mut self.calls,
                    call_id,
                    destination,
                    Err(CallError::Other(error.to_string())),
                ),
            }
        }
    }

    /// Sends the next fragment of the current destination, or moves on if none is left.
    fn next_fragment(&mut self, call_id: CallId, actions: &mut Actions<Crypto>) {
        let call = self.calls.get_mut(&call_id).expect("the call exists");
        let (destination, fragments) = call.current.as_mut().expect("a destination is current");
        let destination = destination.clone();
        let Some(fragment) = fragments.pop_front() else {
            call.current = None;
            call_result(&mut self.calls, call_id, destination, Ok(()));
            return self.next_destination(call_id, actions);
        };
        let state = self.peer(&destination);
        let id = state.next_send_id;
        state.next_send_id = state.next_send_id.wrapping_add(1);
        state.calls.insert(id, call_id);
        let crypto_actions = state.crypto.handle(CryptoEvent::Send {
            id,
            message: Message::new(fragment.payload, fragment.topic),
        });
        self.perform(&destination, crypto_actions, actions);
    }

    /// One fragment of the call's current destination was sent, or failed. A failed fragment
    /// ends its destination: the fragments after it are not sent.
    fn on_fragment_sent(
        &mut self,
        call_id: CallId,
        result: Result<(), CallError>,
        fatal: bool,
        actions: &mut Actions<Crypto>,
    ) {
        let Some(call) = self.calls.get_mut(&call_id) else {
            return;
        };
        if result.is_ok() {
            return self.next_fragment(call_id, actions);
        }
        let (endpoint, _) = call.current.take().expect("a destination is current");
        call.fatal = fatal;
        call_result(&mut self.calls, call_id, endpoint, result);
        self.next_destination(call_id, actions);
    }

    fn new_timer(&mut self) -> TimerId {
        self.next_timer += 1;
        self.next_timer
    }

    /// The state of `peer`, created on first use.
    fn peer(&mut self, peer: &Endpoint) -> &mut Peer<Crypto> {
        let position = match self
            .peers
            .0
            .iter()
            .position(|(endpoint, _)| endpoint == peer)
        {
            Some(position) => position,
            None => {
                self.peers.0.push((
                    peer.clone(),
                    Peer {
                        crypto: (self.new_provider.0)(),
                        next_send_id: 0,
                        calls: BTreeMap::new(),
                        running_timers: BTreeMap::new(),
                        last_received: None,
                        last_write_error: None,
                    },
                ));
                self.peers.0.len() - 1
            }
        };
        &mut self.peers.0[position].1
    }
}

impl<Crypto: CryptoProvider> PeerList<Crypto> {
    fn get_mut(&mut self, peer: &Endpoint) -> Option<&mut Peer<Crypto>> {
        self.0
            .iter_mut()
            .find(|(endpoint, _)| endpoint == peer)
            .map(|(_, peer)| peer)
    }
}

fn call_result(
    calls: &mut BTreeMap<CallId, Call>,
    call_id: CallId,
    endpoint: Endpoint,
    result: Result<(), CallError>,
) {
    calls
        .get_mut(&call_id)
        .expect("the call exists")
        .results
        .push((endpoint, result));
}

/// The error the app sees for a send that the crypto provider failed.
fn call_error<Crypto: CryptoProvider>(error: CryptoError, peer: &Peer<Crypto>) -> CallError {
    match (error, peer.last_write_error) {
        (CryptoError::WriteFailed, Some(WriteFailure::Unreachable)) => CallError::Unreachable,
        (CryptoError::WriteFailed, kind) => CallError::Other(format!("write failed: {kind:?}")),
        (error, _) => CallError::Other(format!("{error:?}")),
    }
}

fn complete<T>(call_id: CallId, call: Call) -> CoreAction<T> {
    let mut results = call
        .results
        .into_iter()
        .map(|(endpoint, result)| EndpointSendResult {
            endpoint,
            result: result.map_err(SendError::from),
        });
    if call.is_broadcast {
        return CoreAction::CompleteBroadcast {
            call: call_id,
            results: results.collect(),
        };
    }
    let result = results.next().expect("a send has one destination").result;
    CoreAction::CompleteSend {
        call: call_id,
        result,
    }
}
