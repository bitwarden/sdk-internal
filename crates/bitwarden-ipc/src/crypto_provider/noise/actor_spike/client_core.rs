//! The IPC client without I/O: one state value and [`ClientCore::handle`].
//!
//! The core holds one session per peer, behind [`SessionProtocol`], and everything the client
//! decides: whether it runs, which peer a frame belongs to, how a payload is split into fragments
//! and put back together, which incoming messages go to the RPC handlers, and how the sends of a
//! broadcast follow each other. The [driver](super::client_driver) owns the backend, the tasks, and
//! the timers. It feeds each [`CoreEvent`] in and performs the [`CoreAction`]s that come out.
//!
//! ```text
//!   API calls ────────┐
//!   received frames ──┼──► ClientCore::handle ──► actions ──┬──► writes to the backend
//!   write results ────┤        │                            ├──► messages for subscriptions
//!   fired timers ─────┘        ▼                            ├──► RPC requests for handlers
//!                     one SessionProtocol per peer          ├──► API call results
//!                                                           └──► timers to start
//! ```

use std::collections::{HashMap, VecDeque};

use super::session_protocol::{
    Message, ProtocolAction, ProtocolEvent, SendError as SessionError, SendId, SessionProtocol,
};
use crate::{
    broadcast::EndpointSendResult,
    endpoint::{Endpoint, Source},
    error::{ErrorKind, SendError},
    fragmentation::{Fragments, REASSEMBLY_IDLE_TIMEOUT, REASSEMBLY_TIMEOUT, Reassembler},
    message::{IncomingMessage, OutgoingMessage},
    rpc::request_message::RPC_REQUEST_PAYLOAD_TYPE_NAME,
};

/// Identifies one API call (a send or a broadcast). The driver completes the call with the same
/// id.
pub(crate) type CallId = u64;
/// Identifies one write to the backend. The driver reports its result with the same id.
pub(crate) type WriteId = u64;
/// Identifies one started timer. Starting or cancelling a peer's timer gives the peer a new id, so
/// a timer that was replaced or cancelled fires with an old id, and the core ignores it.
pub(crate) type TimerId = u64;

/// Something that happened to the client. `T` is the session protocol's timer tag.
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
    /// A timer fired.
    TimerFired {
        peer: Endpoint,
        timer: TimerId,
        tag: T,
    },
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
    /// Start a timer for the peer's session, and report it as [`CoreEvent::TimerFired`].
    StartTimer {
        peer: Endpoint,
        timer: TimerId,
        tag: T,
    },
    /// The client stopped: stop receiving, and end the subscriptions.
    Stopped,
}

type Actions<P> = Vec<CoreAction<<P as SessionProtocol>::TimerTag>>;

pub(crate) struct ClientCore<P: SessionProtocol> {
    new_session: fn() -> P,
    /// The payload limit of the session protocol. All sessions of a client use one protocol.
    max_payload_len: usize,
    running: bool,
    peers: HashMap<Endpoint, Peer<P>>,
    calls: HashMap<CallId, Call>,
    /// The writes the driver has not completed, with the peer and the session's tag.
    writes: HashMap<WriteId, (Endpoint, P::WriteTag)>,
    next_write: WriteId,
    next_timer: TimerId,
    reassembler: Reassembler,
}

struct Peer<P: SessionProtocol> {
    session: P,
    next_send_id: SendId,
    /// The API call that each of the session's pending sends belongs to.
    calls: HashMap<SendId, CallId>,
    armed_timer: TimerId,
    /// The source and destination of the last frame from this peer. A message that the session
    /// delivers later, for example after a handshake, carries them.
    last_received: Option<(Source, Endpoint)>,
    /// The kind of the last failed write. The session reports only that a write failed; the core
    /// needs the kind to complete the send with the right error.
    last_write_error: Option<ErrorKind>,
}

/// An API call in progress: the messages still to send, one destination at a time, and the
/// results so far.
struct Call {
    is_broadcast: bool,
    /// The messages for the destinations that have not started.
    waiting: VecDeque<OutgoingMessage>,
    /// The destination being sent to, and the fragments of its message that have not been sent.
    current: Option<(Endpoint, Fragments)>,
    results: Vec<EndpointSendResult>,
    /// A fatal error ended the call. The destinations after it are not tried.
    fatal: bool,
}

impl<P: SessionProtocol> ClientCore<P> {
    pub(crate) fn new(new_session: fn() -> P) -> Self {
        Self {
            new_session,
            max_payload_len: new_session().max_payload_len(),
            running: false,
            peers: HashMap::new(),
            calls: HashMap::new(),
            writes: HashMap::new(),
            next_write: 0,
            next_timer: 0,
            reassembler: Reassembler::new(REASSEMBLY_TIMEOUT, REASSEMBLY_IDLE_TIMEOUT),
        }
    }

    /// The session with `peer`, if the client has one.
    pub(crate) fn session(&self, peer: &Endpoint) -> Option<&P> {
        self.peers.get(peer).map(|peer| &peer.session)
    }

    /// Applies `event` and returns what the driver must do, in order.
    pub(crate) fn handle(&mut self, event: CoreEvent<P::TimerTag>) -> Actions<P> {
        let mut actions = Vec::new();
        match event {
            CoreEvent::Start => self.running = true,
            CoreEvent::Stop => self.stop(&mut actions),
            CoreEvent::Send { call, message } => {
                self.start_call(call, false, VecDeque::from([message]), &mut actions)
            }
            CoreEvent::Broadcast {
                call,
                endpoints,
                payload,
                topic,
            } => {
                let messages = endpoints
                    .into_iter()
                    .map(|destination| OutgoingMessage {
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
            CoreEvent::TimerFired { peer, timer, tag } => {
                let Some(state) = self.peers.get_mut(&peer) else {
                    return actions;
                };
                if state.armed_timer == timer {
                    let session_actions = state.session.handle(ProtocolEvent::TimerFired(tag));
                    self.perform(&peer, session_actions, &mut actions);
                }
            }
        }
        actions
    }

    /// Stops the client. Every session fails the sends that wait. Writes already asked for still
    /// complete.
    fn stop(&mut self, actions: &mut Actions<P>) {
        if !self.running {
            return;
        }
        self.running = false;
        let peers: Vec<_> = self.peers.keys().cloned().collect();
        for peer in peers {
            let session_actions = self.peer(&peer).session.handle(ProtocolEvent::Stop);
            self.perform(&peer, session_actions, actions);
        }
        actions.push(CoreAction::Stopped);
    }

    /// A frame from a peer goes to that peer's session. A frame after the client stopped is
    /// dropped: the client has one receive path, and it ends with the client.
    fn on_received(&mut self, message: IncomingMessage, actions: &mut Actions<P>) {
        if !self.running {
            return;
        }
        let peer: Endpoint = message.source.clone().into();
        let state = self.peer(&peer);
        state.last_received = Some((message.source, message.destination));
        let session_actions = state.session.handle(ProtocolEvent::Received(Message::new(
            message.payload,
            message.topic,
        )));
        self.perform(&peer, session_actions, actions);
    }

    fn on_write_completed(
        &mut self,
        write: WriteId,
        result: Result<(), ErrorKind>,
        actions: &mut Actions<P>,
    ) {
        let Some((peer, tag)) = self.writes.remove(&write) else {
            return;
        };
        let state = self.peer(&peer);
        state.last_write_error = result.err();
        let session_actions = state.session.handle(ProtocolEvent::WriteCompleted {
            tag,
            ok: result.is_ok(),
        });
        self.perform(&peer, session_actions, actions);
        // A fatal backend error stops the client, as it does for every other client.
        if result == Err(ErrorKind::Fatal) {
            self.stop(actions);
        }
    }

    /// Performs the actions of `peer`'s session that concern the core, and turns the rest into
    /// actions for the driver.
    fn perform(
        &mut self,
        peer: &Endpoint,
        session_actions: Vec<ProtocolAction<P::WriteTag, P::TimerTag>>,
        actions: &mut Actions<P>,
    ) {
        for action in session_actions {
            match action {
                ProtocolAction::Write { frame, tag } => {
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
                ProtocolAction::Deliver(message) => self.deliver(peer, message, actions),
                ProtocolAction::CompleteSend { id, result } => {
                    let state = self.peer(peer);
                    let Some(call) = state.calls.remove(&id) else {
                        continue;
                    };
                    let fatal = state.last_write_error == Some(ErrorKind::Fatal);
                    let result = result.map_err(|error| client_error(error, state));
                    self.on_fragment_sent(call, result, fatal, actions);
                }
                ProtocolAction::StartTimer(tag) => {
                    self.next_timer += 1;
                    self.peer(peer).armed_timer = self.next_timer;
                    actions.push(CoreAction::StartTimer {
                        peer: peer.clone(),
                        timer: self.next_timer,
                        tag,
                    });
                }
                ProtocolAction::CancelTimer => {
                    self.next_timer += 1;
                    self.peer(peer).armed_timer = self.next_timer;
                }
            }
        }
    }

    /// Puts fragments back together, and sends RPC requests to the handlers and everything else
    /// to the subscriptions.
    fn deliver(&mut self, peer: &Endpoint, message: Message, actions: &mut Actions<P>) {
        let (source, destination) = self
            .peer(peer)
            .last_received
            .clone()
            .expect("a session delivers only after it received a frame");
        let incoming = IncomingMessage {
            payload: message.payload,
            destination,
            source,
            topic: message.topic,
        };
        let Some(incoming) = self.reassembler.process(incoming) else {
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
        waiting: VecDeque<OutgoingMessage>,
        actions: &mut Actions<P>,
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
    fn next_destination(&mut self, call_id: CallId, actions: &mut Actions<P>) {
        let max_payload_len = self.max_payload_len;
        loop {
            let Some(call) = self.calls.get_mut(&call_id) else {
                return;
            };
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
            match Fragments::split(message, max_payload_len) {
                Ok(fragments) => {
                    call.current = Some((destination, fragments));
                    self.next_fragment(call_id, actions);
                    return;
                }
                // A message that cannot be split fails only its own destination.
                Err(error) => call.results.push(EndpointSendResult {
                    endpoint: destination,
                    result: Err(SendError::Other(error.to_string())),
                }),
            }
        }
    }

    /// Sends the next fragment of the current destination, or moves on if none is left.
    fn next_fragment(&mut self, call_id: CallId, actions: &mut Actions<P>) {
        let call = self.calls.get_mut(&call_id).expect("the call exists");
        let (destination, fragments) = call.current.as_mut().expect("a destination is current");
        let destination = destination.clone();
        let Some(fragment) = fragments.next() else {
            call.current = None;
            call.results.push(EndpointSendResult {
                endpoint: destination,
                result: Ok(()),
            });
            return self.next_destination(call_id, actions);
        };
        let state = self.peer(&destination);
        let id = state.next_send_id;
        state.next_send_id = state.next_send_id.wrapping_add(1);
        state.calls.insert(id, call_id);
        let session_actions = state.session.handle(ProtocolEvent::Send {
            id,
            message: Message::new(fragment.payload, fragment.topic),
        });
        self.perform(&destination, session_actions, actions);
    }

    /// One fragment of the call's current destination was sent, or failed. A failed fragment
    /// ends its destination: the fragments after it are not sent.
    fn on_fragment_sent(
        &mut self,
        call_id: CallId,
        result: Result<(), SendError>,
        fatal: bool,
        actions: &mut Actions<P>,
    ) {
        let Some(call) = self.calls.get_mut(&call_id) else {
            return;
        };
        if result.is_ok() {
            return self.next_fragment(call_id, actions);
        }
        let (endpoint, _) = call.current.take().expect("a destination is current");
        call.results.push(EndpointSendResult { endpoint, result });
        call.fatal = fatal;
        self.next_destination(call_id, actions);
    }

    /// The state of `peer`, created on first use.
    fn peer(&mut self, peer: &Endpoint) -> &mut Peer<P> {
        let new_session = self.new_session;
        self.peers.entry(peer.clone()).or_insert_with(|| Peer {
            session: new_session(),
            next_send_id: 0,
            calls: HashMap::new(),
            armed_timer: 0,
            last_received: None,
            last_write_error: None,
        })
    }
}

/// The error the app sees for a failed send of the session.
fn client_error<P: SessionProtocol>(error: SessionError, peer: &Peer<P>) -> SendError {
    match (error, peer.last_write_error) {
        (SessionError::WriteFailed, Some(ErrorKind::Unreachable)) => SendError::Unreachable,
        (SessionError::WriteFailed, kind) => SendError::Other(format!("write failed: {kind:?}")),
        (error, _) => SendError::Other(format!("{error:?}")),
    }
}

fn complete<T>(call_id: CallId, mut call: Call) -> CoreAction<T> {
    if call.is_broadcast {
        return CoreAction::CompleteBroadcast {
            call: call_id,
            results: call.results,
        };
    }
    let result = call
        .results
        .pop()
        .expect("a send has one destination")
        .result;
    CoreAction::CompleteSend {
        call: call_id,
        result,
    }
}
