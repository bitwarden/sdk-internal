//! A `stateright` model of two [`ClientCore`]s that talk over a network.
//!
//! Each client works through a short script of API calls (sends, a broadcast, an RPC request,
//! stop and start), one call at a time, at any point. The network keeps frames in order per
//! direction. The model checker tries every [`ClientChoice`] in every state it reaches and checks
//! the properties in [`ClientModel::properties`].
//!
//! The model stands in for the driver: it performs the core's actions, holds the writes until a
//! choice completes them, runs the RPC handler, and fires timers when a choice says so.

use std::{collections::VecDeque, fmt::Debug, hash::Hash};

use serde::{Deserialize, Serialize};
use stateright::{Model, Property};

use super::{
    super::{
        client_core::{ClientCore, CoreAction, CoreEvent, TimerId, WriteId},
        client_driver::rpc_response,
        plaintext_session::PlaintextSession,
        session_protocol::{ProtocolAction, ProtocolEvent, SendId, SessionProtocol},
    },
    replay_network::{endpoint, source, unreachable_endpoint},
};
use crate::{
    endpoint::{Endpoint, Source},
    error::ErrorKind,
    fragmentation::fragment_id,
    message::{IncomingMessage, OutgoingMessage},
    rpc::{
        request::RpcRequest,
        request_message::{RPC_REQUEST_PAYLOAD_TYPE_NAME, RpcRequestMessage, RpcRequestPayload},
        response_message::RPC_RESPONSE_PAYLOAD_TYPE_NAME,
    },
    serde_utils,
};

pub(crate) const A: usize = 0;
pub(crate) const B: usize = 1;

fn other(client: usize) -> usize {
    1 - client
}

/// The request of the model's RPC calls. The handler answers [`PONG`].
#[derive(Serialize, Deserialize)]
pub(crate) struct Ping;

impl RpcRequest for Ping {
    type Response = String;
    const NAME: &str = "Ping";
}

pub(crate) const PONG: &str = "pong";

/// The topic of the response to `client`'s request `id`.
pub(crate) fn response_topic(client: usize, id: u8) -> String {
    format!("{RPC_RESPONSE_PAYLOAD_TYPE_NAME}:{client}-{id}")
}

/// `client`'s RPC request `id` to the other client, as `IpcClientExt::request` sends it, with a
/// fixed request id.
pub(crate) fn request_message(client: usize, id: u8) -> OutgoingMessage {
    let message = RpcRequestMessage {
        request: Ping,
        request_id: format!("{client}-{id}"),
        request_type: Ping::NAME.to_owned(),
        response_topic: response_topic(client, id),
    };
    OutgoingMessage {
        payload: serde_utils::to_vec(&message).expect("serializable"),
        destination: endpoint(other(client)),
        topic: Some(RPC_REQUEST_PAYLOAD_TYPE_NAME.to_owned()),
    }
}

/// A plaintext session with a payload limit small enough that a model payload needs two
/// fragments: a fragment carries 130 bytes, so a payload of 259 bytes is split in two.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SmallPlaintextSession(PlaintextSession);

/// The payload limit of [`SmallPlaintextSession`].
pub(crate) const SMALL_PAYLOAD_LIMIT: usize = 258;

impl SessionProtocol for SmallPlaintextSession {
    type WriteTag = SendId;
    type TimerTag = std::convert::Infallible;

    fn max_payload_len(&self) -> usize {
        SMALL_PAYLOAD_LIMIT
    }

    fn handle(
        &mut self,
        event: ProtocolEvent<SendId, Self::TimerTag>,
    ) -> Vec<ProtocolAction<SendId, Self::TimerTag>> {
        self.0.handle(event)
    }
}

/// A session protocol that the model can hold: its state and tags can be compared, hashed, and
/// shared between the checker's threads.
pub(crate) trait ModelProtocol:
    SessionProtocol<
        WriteTag: Clone + Eq + Hash + Debug + Send + Sync,
        TimerTag: Clone + Eq + Hash + Debug + Send + Sync,
    > + Clone
    + Eq
    + Hash
    + Debug
    + Send
    + Sync
    + 'static
{
}

impl<P> ModelProtocol for P where
    P: SessionProtocol<
            WriteTag: Clone + Eq + Hash + Debug + Send + Sync,
            TimerTag: Clone + Eq + Hash + Debug + Send + Sync,
        > + Clone
        + Eq
        + Hash
        + Debug
        + Send
        + Sync
        + 'static
{
}

/// One API call of a client's script.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ApiCall {
    /// Send `payload` on `topic` to the other client.
    Send {
        payload: Vec<u8>,
        topic: Option<String>,
    },
    /// Broadcast `payload` to the other client and to an endpoint that no client has.
    Broadcast {
        payload: Vec<u8>,
    },
    /// Send RPC request `id` to the other client, whose handler answers it.
    Request {
        id: u8,
    },
    Stop,
    Start,
}

/// A message as the model keeps it: in a write, on the network, or delivered.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ModelMessage {
    pub(crate) payload: Vec<u8>,
    pub(crate) topic: Option<String>,
    pub(crate) destination: Endpoint,
}

impl From<OutgoingMessage> for ModelMessage {
    fn from(message: OutgoingMessage) -> Self {
        Self {
            payload: message.payload,
            topic: message.topic,
            destination: message.destination,
        }
    }
}

impl From<IncomingMessage> for ModelMessage {
    fn from(message: IncomingMessage) -> Self {
        Self {
            payload: message.payload,
            topic: message.topic,
            destination: message.destination,
        }
    }
}

/// One client: its core, and what its driver and its app hold.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ModelClient<P: ModelProtocol> {
    pub(crate) core: ClientCore<P>,
    /// The index of the next call in the client's script.
    pub(crate) next_api_call: usize,
    /// Writes that the core asked for and the backend has not completed, oldest first.
    pub(crate) pending_writes: VecDeque<(WriteId, ModelMessage)>,
    pub(crate) session_timers: Vec<(Endpoint, TimerId, P::TimerTag)>,
    pub(crate) reassembly_timers: Vec<TimerId>,
    /// RPC requests that the core gave to the handler and that have no response yet.
    pub(crate) handler_requests: VecDeque<(Vec<u8>, Source)>,
    /// The number of completions of each API call, by call id less one.
    pub(crate) completions: Vec<u8>,
    /// The result of each API call, as text, once it completed.
    pub(crate) results: Vec<Option<String>>,
    /// Every message the app or the handler asked to send, one per destination.
    pub(crate) sent: Vec<ModelMessage>,
    /// Every message given to the subscriptions, in order.
    pub(crate) delivered: Vec<ModelMessage>,
    /// Every RPC request given to the handler, in order.
    pub(crate) handled: Vec<ModelMessage>,
    /// The incomplete messages that a reassembly timer discarded.
    pub(crate) expired: Vec<(Source, u64)>,
    /// The message ids of the delivered messages that came in fragments.
    pub(crate) delivered_fragmented: Vec<(Source, u64)>,
    pub(crate) wrote_while_stopped: bool,
    pub(crate) delivered_while_stopped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ClientWorld<P: ModelProtocol> {
    pub(crate) clients: [ModelClient<P>; 2],
    /// `in_flight_to[c]` holds the frames on their way to client `c`, oldest first.
    pub(crate) in_flight_to: [VecDeque<ModelMessage>; 2],
}

/// One thing that can happen next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ClientChoice {
    /// The client's app makes its next API call.
    ApiCall(usize),
    /// The client's backend completes the oldest pending write. A frame to the other client goes
    /// on the network; a frame to the unreachable endpoint fails as unreachable.
    WriteCompletes(usize),
    /// The client's backend fails the oldest pending write. The frame does not go out.
    WriteFails(usize),
    /// The client reads the oldest frame on its way to it.
    Receives(usize),
    /// The network loses the oldest frame on its way to the client.
    NetworkLoses(usize),
    /// One of the client's session timers fires.
    SessionTimerFires(usize, TimerId),
    /// One of the client's reassembly timers fires.
    ReassemblyTimerFires(usize, TimerId),
    /// The client's RPC handler answers the oldest request.
    HandlerResponds(usize),
}

#[derive(Clone)]
pub(crate) struct ClientModel<P> {
    pub(crate) new_session: [fn() -> P; 2],
    pub(crate) scripts: [Vec<ApiCall>; 2],
    pub(crate) write_failures: bool,
    pub(crate) lossy_network: bool,
    /// Session timers can fire. Reassembly timers always can.
    pub(crate) session_timers: bool,
}

pub(crate) const COMPLETES_AT_MOST_ONCE: &str = "every_call_completes_at_most_once";
pub(crate) const COMPLETES_ONCE_SETTLED: &str = "every_call_completes_once_settled";
pub(crate) const STOPPED_WRITES_NOTHING: &str = "a_stopped_client_writes_nothing";
pub(crate) const STOPPED_DELIVERS_NOTHING: &str = "a_stopped_client_delivers_nothing";
pub(crate) const DELIVERED_WAS_SENT: &str = "every_delivered_message_was_sent";
pub(crate) const RESPONSE_TO_REQUESTER: &str = "rpc_responses_reach_only_their_requester";
pub(crate) const EXPIRED_NEVER_DELIVERED: &str = "expired_messages_are_never_delivered";

impl<P: ModelProtocol> ClientModel<P> {
    /// Whether nothing more happens until an app makes a call: no write waits, no frame is in
    /// flight, no RPC request waits for its handler, and no timer can fire.
    pub(crate) fn is_settled(&self, world: &ClientWorld<P>) -> bool {
        world.in_flight_to.iter().all(VecDeque::is_empty)
            && world.clients.iter().all(|client| {
                client.pending_writes.is_empty()
                    && client.handler_requests.is_empty()
                    && client.reassembly_timers.is_empty()
                    && (!self.session_timers || client.session_timers.is_empty())
            })
    }

    /// Passes `event` to `client`'s core and performs the actions it returns. `fragment` is the
    /// id of the fragment that the event carries, if it carries one.
    fn handle(
        world: &mut ClientWorld<P>,
        client: usize,
        event: CoreEvent<P::TimerTag>,
        fragment: Option<(Source, u64)>,
    ) {
        let model_client = &mut world.clients[client];
        let actions = model_client.core.handle(event);
        let running = model_client.core.is_running();
        for action in actions {
            match action {
                CoreAction::Write { write, message } => {
                    model_client.wrote_while_stopped |= !running;
                    model_client
                        .pending_writes
                        .push_back((write, message.into()));
                }
                CoreAction::Deliver(message) => {
                    model_client.delivered_while_stopped |= !running;
                    // A reassembled message completes with the fragment that this event carries.
                    if let Some(fragment) = fragment.clone() {
                        model_client.delivered_fragmented.push(fragment);
                    }
                    model_client.delivered.push(message.into());
                }
                CoreAction::RunHandler(message) => {
                    model_client.delivered_while_stopped |= !running;
                    model_client
                        .handler_requests
                        .push_back((message.payload.clone(), message.source.clone()));
                    model_client.handled.push(message.into());
                }
                CoreAction::CompleteSend { call, result } => {
                    complete(model_client, call, format!("{result:?}"))
                }
                CoreAction::CompleteBroadcast { call, results } => {
                    complete(model_client, call, format!("{results:?}"))
                }
                CoreAction::StartSessionTimer { peer, timer, tag } => {
                    model_client.session_timers.retain(|(p, _, _)| *p != peer);
                    model_client.session_timers.push((peer, timer, tag));
                }
                CoreAction::StartReassemblyTimer { timer, .. } => {
                    model_client.reassembly_timers.push(timer)
                }
                CoreAction::Stopped => {}
            }
        }
    }

    /// Starts an API call of `client` that sends `message`, and returns its call id.
    fn send(world: &mut ClientWorld<P>, client: usize, message: OutgoingMessage) {
        let model_client = &mut world.clients[client];
        let call = new_call(model_client);
        model_client.sent.push(message.clone().into());
        Self::handle(world, client, CoreEvent::Send { call, message }, None);
    }
}

fn new_call<P: ModelProtocol>(client: &mut ModelClient<P>) -> u64 {
    client.completions.push(0);
    client.results.push(None);
    client.completions.len() as u64
}

fn complete<P: ModelProtocol>(client: &mut ModelClient<P>, call: u64, result: String) {
    let index = call as usize - 1;
    client.completions[index] += 1;
    client.results[index] = Some(result);
}

impl<P: ModelProtocol> Model for ClientModel<P> {
    type State = ClientWorld<P>;
    type Action = ClientChoice;

    fn init_states(&self) -> Vec<ClientWorld<P>> {
        let client = |index: usize| {
            let mut core = ClientCore::new(self.new_session[index], 0);
            core.handle(CoreEvent::Start);
            ModelClient {
                core,
                next_api_call: 0,
                pending_writes: VecDeque::new(),
                session_timers: Vec::new(),
                reassembly_timers: Vec::new(),
                handler_requests: VecDeque::new(),
                completions: Vec::new(),
                results: Vec::new(),
                sent: Vec::new(),
                delivered: Vec::new(),
                handled: Vec::new(),
                expired: Vec::new(),
                delivered_fragmented: Vec::new(),
                wrote_while_stopped: false,
                delivered_while_stopped: false,
            }
        };
        vec![ClientWorld {
            clients: [client(A), client(B)],
            in_flight_to: [VecDeque::new(), VecDeque::new()],
        }]
    }

    fn actions(&self, world: &ClientWorld<P>, choices: &mut Vec<ClientChoice>) {
        for client in [A, B] {
            let model_client = &world.clients[client];
            if model_client.next_api_call < self.scripts[client].len() {
                choices.push(ClientChoice::ApiCall(client));
            }
            if !model_client.pending_writes.is_empty() {
                choices.push(ClientChoice::WriteCompletes(client));
                if self.write_failures {
                    choices.push(ClientChoice::WriteFails(client));
                }
            }
            if !world.in_flight_to[client].is_empty() {
                choices.push(ClientChoice::Receives(client));
                if self.lossy_network {
                    choices.push(ClientChoice::NetworkLoses(client));
                }
            }
            if self.session_timers {
                for (_, timer, _) in &model_client.session_timers {
                    choices.push(ClientChoice::SessionTimerFires(client, *timer));
                }
            }
            for timer in &model_client.reassembly_timers {
                choices.push(ClientChoice::ReassemblyTimerFires(client, *timer));
            }
            if !model_client.handler_requests.is_empty() {
                choices.push(ClientChoice::HandlerResponds(client));
            }
        }
    }

    fn next_state(&self, last: &ClientWorld<P>, choice: ClientChoice) -> Option<ClientWorld<P>> {
        let mut world = last.clone();
        match choice {
            ClientChoice::ApiCall(client) => {
                let call = self.scripts[client][world.clients[client].next_api_call].clone();
                world.clients[client].next_api_call += 1;
                self.api_call(&mut world, client, call);
            }
            ClientChoice::WriteCompletes(client) => {
                let (write, message) = world.clients[client].pending_writes.pop_front()?;
                let result = if message.destination == endpoint(other(client)) {
                    world.in_flight_to[other(client)].push_back(message);
                    Ok(())
                } else {
                    Err(ErrorKind::Unreachable)
                };
                Self::handle(
                    &mut world,
                    client,
                    CoreEvent::WriteCompleted { write, result },
                    None,
                );
            }
            ClientChoice::WriteFails(client) => {
                let (write, _) = world.clients[client].pending_writes.pop_front()?;
                Self::handle(
                    &mut world,
                    client,
                    CoreEvent::WriteCompleted {
                        write,
                        result: Err(ErrorKind::Other),
                    },
                    None,
                );
            }
            ClientChoice::Receives(client) => {
                let message = world.in_flight_to[client].pop_front()?;
                let from = source(other(client));
                let fragment = fragment_id(&message.payload)
                    .filter(|_| is_fragment_topic(&message.topic))
                    .map(|(id, _)| (from.clone(), id));
                let incoming = IncomingMessage {
                    payload: message.payload,
                    destination: message.destination,
                    source: from,
                    topic: message.topic,
                };
                Self::handle(&mut world, client, CoreEvent::Received(incoming), fragment);
            }
            ClientChoice::NetworkLoses(client) => {
                world.in_flight_to[client].pop_front()?;
            }
            ClientChoice::SessionTimerFires(client, timer) => {
                let timers = &mut world.clients[client].session_timers;
                let position = timers.iter().position(|(_, id, _)| *id == timer)?;
                let (peer, timer, tag) = timers.remove(position);
                Self::handle(
                    &mut world,
                    client,
                    CoreEvent::SessionTimerFired { peer, timer, tag },
                    None,
                );
            }
            ClientChoice::ReassemblyTimerFires(client, timer) => {
                let model_client = &mut world.clients[client];
                let position = model_client
                    .reassembly_timers
                    .iter()
                    .position(|id| *id == timer)?;
                model_client.reassembly_timers.remove(position);
                let before = model_client.core.incomplete_messages();
                Self::handle(
                    &mut world,
                    client,
                    CoreEvent::ReassemblyTimerFired(timer),
                    None,
                );
                let model_client = &mut world.clients[client];
                let after = model_client.core.incomplete_messages();
                model_client
                    .expired
                    .extend(before.into_iter().filter(|key| !after.contains(key)));
            }
            ClientChoice::HandlerResponds(client) => {
                let (payload, from) = world.clients[client].handler_requests.pop_front()?;
                let request = RpcRequestPayload::from_slice(payload).expect("a model request");
                let response = rpc_response(&request, from, Ok(Box::new(PONG.to_owned())))
                    .expect("a response");
                Self::send(&mut world, client, response);
            }
        }
        Some(world)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(COMPLETES_AT_MOST_ONCE, |_, world: &ClientWorld<P>| {
                world
                    .clients
                    .iter()
                    .all(|client| client.completions.iter().all(|count| *count <= 1))
            }),
            Property::always(
                COMPLETES_ONCE_SETTLED,
                |model: &ClientModel<P>, world: &ClientWorld<P>| {
                    !model.is_settled(world)
                        || world
                            .clients
                            .iter()
                            .all(|client| client.completions.iter().all(|count| *count == 1))
                },
            ),
            Property::always(STOPPED_WRITES_NOTHING, |_, world: &ClientWorld<P>| {
                world
                    .clients
                    .iter()
                    .all(|client| !client.wrote_while_stopped)
            }),
            Property::always(STOPPED_DELIVERS_NOTHING, |_, world: &ClientWorld<P>| {
                world
                    .clients
                    .iter()
                    .all(|client| !client.delivered_while_stopped)
            }),
            Property::always(DELIVERED_WAS_SENT, delivered_was_sent),
            Property::always(RESPONSE_TO_REQUESTER, |_, world: &ClientWorld<P>| {
                [A, B].iter().all(|&client| {
                    world.clients[client]
                        .delivered
                        .iter()
                        .filter_map(|message| message.topic.as_deref())
                        .filter(|topic| topic.starts_with(RPC_RESPONSE_PAYLOAD_TYPE_NAME))
                        .all(|topic| (0..=u8::MAX).any(|id| topic == response_topic(client, id)))
                })
            }),
            Property::always(EXPIRED_NEVER_DELIVERED, |_, world: &ClientWorld<P>| {
                world.clients.iter().all(|client| {
                    client
                        .expired
                        .iter()
                        .all(|key| !client.delivered_fragmented.contains(key))
                })
            }),
            // The properties below check that the model reaches the interesting states at all.
            Property::sometimes(
                "sometimes_a_fragmented_message_is_delivered",
                |_, world: &ClientWorld<P>| {
                    world
                        .clients
                        .iter()
                        .any(|client| !client.delivered_fragmented.is_empty())
                },
            ),
            Property::sometimes(
                "sometimes_an_incomplete_message_expires",
                |_, world: &ClientWorld<P>| {
                    world
                        .clients
                        .iter()
                        .any(|client| !client.expired.is_empty())
                },
            ),
            Property::sometimes(
                "sometimes_an_rpc_response_is_delivered",
                |_, world: &ClientWorld<P>| {
                    world.clients.iter().any(|client| {
                        client.delivered.iter().any(|message| {
                            message.topic.as_deref().is_some_and(|topic| {
                                topic.starts_with(RPC_RESPONSE_PAYLOAD_TYPE_NAME)
                            })
                        })
                    })
                },
            ),
        ]
    }
}

impl<P: ModelProtocol> ClientModel<P> {
    fn api_call(&self, world: &mut ClientWorld<P>, client: usize, call: ApiCall) {
        match call {
            ApiCall::Send { payload, topic } => {
                let message = OutgoingMessage {
                    payload,
                    destination: endpoint(other(client)),
                    topic,
                };
                Self::send(world, client, message);
            }
            ApiCall::Broadcast { payload } => {
                let model_client = &mut world.clients[client];
                let call = new_call(model_client);
                let endpoints = vec![endpoint(other(client)), unreachable_endpoint()];
                for destination in &endpoints {
                    model_client.sent.push(ModelMessage {
                        payload: payload.clone(),
                        topic: None,
                        destination: destination.clone(),
                    });
                }
                Self::handle(
                    world,
                    client,
                    CoreEvent::Broadcast {
                        call,
                        endpoints,
                        payload,
                        topic: None,
                    },
                    None,
                );
            }
            ApiCall::Request { id } => Self::send(world, client, request_message(client, id)),
            ApiCall::Stop => Self::handle(world, client, CoreEvent::Stop, None),
            ApiCall::Start => Self::handle(world, client, CoreEvent::Start, None),
        }
    }
}

fn is_fragment_topic(topic: &Option<String>) -> bool {
    topic
        .as_deref()
        .is_some_and(|topic| topic.starts_with("IpcFragment"))
}

/// Each message that a client delivered or handled is one that the other client sent to it, and
/// no sent message arrives more often than it was sent.
fn delivered_was_sent<P: ModelProtocol>(_: &ClientModel<P>, world: &ClientWorld<P>) -> bool {
    [A, B].iter().all(|&client| {
        let sender = &world.clients[other(client)];
        let receiver = &world.clients[client];
        receiver
            .delivered
            .iter()
            .chain(&receiver.handled)
            .all(|message| {
                let count = |messages: &mut dyn Iterator<Item = &ModelMessage>| {
                    messages.filter(|m| *m == message).count()
                };
                count(&mut receiver.delivered.iter().chain(&receiver.handled))
                    <= count(&mut sender.sent.iter())
            })
    })
}
