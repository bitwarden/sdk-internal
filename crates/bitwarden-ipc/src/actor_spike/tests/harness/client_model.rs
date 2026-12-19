//! A `stateright` model of two [`ClientCore`]s that talk over a network.
//!
//! Each client works through a short script of API calls (sends, a broadcast, an RPC request,
//! stop and start), one call at a time, at any point. The network keeps frames in order per
//! direction. The model checker tries every [`ClientChoice`] in every state it reaches and
//! evaluates the rules of `tests/properties.rs`, listed in [`ClientModel::properties`].
//!
//! The model stands in for the driver: it performs the core's actions, holds the writes until a
//! choice completes them, runs the RPC handler, and fires timers when a choice says so.

use std::{collections::VecDeque, fmt::Debug, hash::Hash};

use serde::{Deserialize, Serialize};
use stateright::{Model, Property};

use super::{
    super::properties::{
        a_stopped_client_delivers_nothing, a_stopped_client_writes_nothing, every_call_completes,
        every_call_completes_at_most_once, every_received_message_was_sent,
        expired_messages_are_never_delivered, rpc_responses_reach_only_their_requester,
    },
    replay_network::{endpoint, source, unreachable_endpoint},
};
use crate::{
    actor_spike::{
        client::{
            core::{
                ClientCore, ClientTimer, CoreAction, CoreEvent, ReassemblyTimeout, TimerId, WriteId,
            },
            driver::rpc_response,
        },
        crypto_provider::no_encryption::NoEncryptionCryptoProvider,
        traits::crypto_provider::{CryptoAction, CryptoEvent, CryptoProvider, SendId},
    },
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

/// A [`NoEncryptionCryptoProvider`] with a payload limit small enough that a model payload needs
/// two fragments: a fragment carries 130 bytes, so a payload of 259 bytes is split in two.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SmallNoEncryptionCryptoProvider(NoEncryptionCryptoProvider);

/// The payload limit of [`SmallNoEncryptionCryptoProvider`].
pub(crate) const SMALL_PAYLOAD_LIMIT: usize = 258;

impl CryptoProvider for SmallNoEncryptionCryptoProvider {
    type WriteTag = SendId;
    type Timer = std::convert::Infallible;

    fn max_payload_len(&self) -> usize {
        SMALL_PAYLOAD_LIMIT
    }

    fn handle(
        &mut self,
        event: CryptoEvent<SendId, Self::Timer>,
    ) -> Vec<CryptoAction<SendId, Self::Timer>> {
        self.0.handle(event)
    }
}

/// A crypto provider that the model can hold: its state, tags, and timers can be compared, hashed,
/// and shared between the checker's threads.
pub(crate) trait ModelProtocol:
    CryptoProvider<
        WriteTag: Clone + Eq + Hash + Debug + Send + Sync,
        Timer: Clone + Eq + Hash + Debug + Send + Sync,
    > + Clone
    + Eq
    + Hash
    + Debug
    + Send
    + Sync
    + 'static
{
}

impl<Crypto> ModelProtocol for Crypto where
    Crypto: CryptoProvider<
            WriteTag: Clone + Eq + Hash + Debug + Send + Sync,
            Timer: Clone + Eq + Hash + Debug + Send + Sync,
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
pub(crate) struct ModelClient<Crypto: ModelProtocol> {
    pub(crate) core: ClientCore<Crypto>,
    /// The index of the next call in the client's script.
    pub(crate) next_api_call: usize,
    /// Writes that the core asked for and the backend has not completed, oldest first.
    pub(crate) pending_writes: VecDeque<(WriteId, ModelMessage)>,
    /// The started timers of the crypto providers, by peer, with the id of their latest start.
    pub(crate) crypto_timers: Vec<(Endpoint, TimerId, Crypto::Timer)>,
    pub(crate) reassembly_timers: Vec<(TimerId, ReassemblyTimeout)>,
    /// The response topics of the RPC requests that the app sent.
    pub(crate) requested_response_topics: Vec<String>,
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
pub(crate) struct ClientWorld<Crypto: ModelProtocol> {
    pub(crate) clients: [ModelClient<Crypto>; 2],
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
    /// A timer of one of the client's crypto providers fires.
    CryptoTimerFires(usize, TimerId),
    /// One of the client's reassembly timers fires.
    ReassemblyTimerFires(usize, TimerId),
    /// The client's RPC handler answers the oldest request.
    HandlerResponds(usize),
}

#[derive(Clone)]
pub(crate) struct ClientModel<Crypto> {
    pub(crate) new_provider: [fn() -> Crypto; 2],
    pub(crate) scripts: [Vec<ApiCall>; 2],
    pub(crate) write_failures: bool,
    pub(crate) lossy_network: bool,
    /// The crypto providers' timers can fire. Reassembly timers always can.
    pub(crate) crypto_timers: bool,
}

pub(crate) const COMPLETES_AT_MOST_ONCE: &str = "every_call_completes_at_most_once";
pub(crate) const COMPLETES_ONCE_SETTLED: &str = "every_call_completes_once_settled";
pub(crate) const STOPPED_WRITES_NOTHING: &str = "a_stopped_client_writes_nothing";
pub(crate) const STOPPED_DELIVERS_NOTHING: &str = "a_stopped_client_delivers_nothing";
pub(crate) const DELIVERED_WAS_SENT: &str = "every_received_message_was_sent";
pub(crate) const RESPONSE_TO_REQUESTER: &str = "rpc_responses_reach_only_their_requester";
pub(crate) const EXPIRED_NEVER_DELIVERED: &str = "expired_messages_are_never_delivered";

impl<Crypto: ModelProtocol> ClientModel<Crypto> {
    /// Whether nothing more happens until an app makes a call: no write waits, no frame is in
    /// flight, no RPC request waits for its handler, and no timer can fire.
    pub(crate) fn is_settled(&self, world: &ClientWorld<Crypto>) -> bool {
        world.in_flight_to.iter().all(VecDeque::is_empty)
            && world.clients.iter().all(|client| {
                client.pending_writes.is_empty()
                    && client.handler_requests.is_empty()
                    && client.reassembly_timers.is_empty()
                    && (!self.crypto_timers || client.crypto_timers.is_empty())
            })
    }

    /// Passes `event` to `client`'s core and performs the actions it returns. `fragment` is the
    /// id of the fragment that the event carries, if it carries one.
    fn handle(
        world: &mut ClientWorld<Crypto>,
        client: usize,
        event: CoreEvent<Crypto::Timer>,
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
                CoreAction::StartTimer {
                    timer: ClientTimer::Peer { peer, timer },
                    id,
                    ..
                } => {
                    // A restarted timer replaces its earlier start.
                    model_client
                        .crypto_timers
                        .retain(|(p, _, t)| !(*p == peer && *t == timer));
                    model_client.crypto_timers.push((peer, id, timer));
                }
                CoreAction::StartTimer {
                    timer: ClientTimer::Reassembly(timeout),
                    id,
                    ..
                } => model_client.reassembly_timers.push((id, timeout)),
                CoreAction::Stopped => {}
            }
        }
    }

    /// Starts an API call of `client` that sends `message`, and returns its call id.
    fn send(world: &mut ClientWorld<Crypto>, client: usize, message: OutgoingMessage) {
        let model_client = &mut world.clients[client];
        let call = new_call(model_client);
        model_client.sent.push(message.clone().into());
        Self::handle(world, client, CoreEvent::Send { call, message }, None);
    }
}

fn new_call<Crypto: ModelProtocol>(client: &mut ModelClient<Crypto>) -> u64 {
    client.completions.push(0);
    client.results.push(None);
    client.completions.len() as u64
}

fn complete<Crypto: ModelProtocol>(client: &mut ModelClient<Crypto>, call: u64, result: String) {
    let index = call as usize - 1;
    client.completions[index] += 1;
    client.results[index] = Some(result);
}

impl<Crypto: ModelProtocol> Model for ClientModel<Crypto> {
    type State = ClientWorld<Crypto>;
    type Action = ClientChoice;

    fn init_states(&self) -> Vec<ClientWorld<Crypto>> {
        let client = |index: usize| {
            let mut core = ClientCore::new(self.new_provider[index], 0);
            core.handle(CoreEvent::Start);
            ModelClient {
                core,
                next_api_call: 0,
                pending_writes: VecDeque::new(),
                crypto_timers: Vec::new(),
                reassembly_timers: Vec::new(),
                requested_response_topics: Vec::new(),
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

    fn actions(&self, world: &ClientWorld<Crypto>, choices: &mut Vec<ClientChoice>) {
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
            if self.crypto_timers {
                for (_, id, _) in &model_client.crypto_timers {
                    choices.push(ClientChoice::CryptoTimerFires(client, *id));
                }
            }
            for (id, _) in &model_client.reassembly_timers {
                choices.push(ClientChoice::ReassemblyTimerFires(client, *id));
            }
            if !model_client.handler_requests.is_empty() {
                choices.push(ClientChoice::HandlerResponds(client));
            }
        }
    }

    fn next_state(
        &self,
        last: &ClientWorld<Crypto>,
        choice: ClientChoice,
    ) -> Option<ClientWorld<Crypto>> {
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
            ClientChoice::CryptoTimerFires(client, id) => {
                let timers = &mut world.clients[client].crypto_timers;
                let position = timers.iter().position(|(_, timer_id, _)| *timer_id == id)?;
                let (peer, id, timer) = timers.remove(position);
                Self::handle(
                    &mut world,
                    client,
                    CoreEvent::TimerFired {
                        timer: ClientTimer::Peer { peer, timer },
                        id,
                    },
                    None,
                );
            }
            ClientChoice::ReassemblyTimerFires(client, id) => {
                let model_client = &mut world.clients[client];
                let position = model_client
                    .reassembly_timers
                    .iter()
                    .position(|(timer_id, _)| *timer_id == id)?;
                let (id, timeout) = model_client.reassembly_timers.remove(position);
                let before = model_client.core.incomplete_messages();
                Self::handle(
                    &mut world,
                    client,
                    CoreEvent::TimerFired {
                        timer: ClientTimer::Reassembly(timeout),
                        id,
                    },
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
            Property::always(COMPLETES_AT_MOST_ONCE, |_, world: &ClientWorld<Crypto>| {
                world
                    .clients
                    .iter()
                    .all(|client| every_call_completes_at_most_once(&client.completions))
            }),
            Property::always(
                COMPLETES_ONCE_SETTLED,
                |model: &ClientModel<Crypto>, world: &ClientWorld<Crypto>| {
                    !model.is_settled(world)
                        || world
                            .clients
                            .iter()
                            .all(|client| every_call_completes(&client.completions))
                },
            ),
            Property::always(STOPPED_WRITES_NOTHING, |_, world: &ClientWorld<Crypto>| {
                world
                    .clients
                    .iter()
                    .all(|client| a_stopped_client_writes_nothing(client.wrote_while_stopped))
            }),
            Property::always(
                STOPPED_DELIVERS_NOTHING,
                |_, world: &ClientWorld<Crypto>| {
                    world.clients.iter().all(|client| {
                        a_stopped_client_delivers_nothing(client.delivered_while_stopped)
                    })
                },
            ),
            Property::always(DELIVERED_WAS_SENT, |_, world: &ClientWorld<Crypto>| {
                [A, B].iter().all(|&client| {
                    let receiver = &world.clients[client];
                    let received: Vec<_> =
                        receiver.delivered.iter().chain(&receiver.handled).collect();
                    let sent: Vec<_> = world.clients[other(client)].sent.iter().collect();
                    every_received_message_was_sent(&sent, &received)
                })
            }),
            Property::always(RESPONSE_TO_REQUESTER, |_, world: &ClientWorld<Crypto>| {
                world.clients.iter().all(|client| {
                    rpc_responses_reach_only_their_requester(
                        &client.requested_response_topics,
                        client
                            .delivered
                            .iter()
                            .map(|message| message.topic.as_deref()),
                    )
                })
            }),
            Property::always(EXPIRED_NEVER_DELIVERED, |_, world: &ClientWorld<Crypto>| {
                world.clients.iter().all(|client| {
                    expired_messages_are_never_delivered(
                        &client.expired,
                        &client.delivered_fragmented,
                    )
                })
            }),
            // The properties below check that the model reaches the interesting states at all.
            Property::sometimes(
                "sometimes_a_fragmented_message_is_delivered",
                |_, world: &ClientWorld<Crypto>| {
                    world
                        .clients
                        .iter()
                        .any(|client| !client.delivered_fragmented.is_empty())
                },
            ),
            Property::sometimes(
                "sometimes_an_incomplete_message_expires",
                |_, world: &ClientWorld<Crypto>| {
                    world
                        .clients
                        .iter()
                        .any(|client| !client.expired.is_empty())
                },
            ),
            Property::sometimes(
                "sometimes_an_rpc_response_is_delivered",
                |_, world: &ClientWorld<Crypto>| {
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

impl<Crypto: ModelProtocol> ClientModel<Crypto> {
    fn api_call(&self, world: &mut ClientWorld<Crypto>, client: usize, call: ApiCall) {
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
            ApiCall::Request { id } => {
                world.clients[client]
                    .requested_response_topics
                    .push(response_topic(client, id));
                Self::send(world, client, request_message(client, id))
            }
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
