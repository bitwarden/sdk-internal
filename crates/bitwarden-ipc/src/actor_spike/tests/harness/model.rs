//! A `stateright` model of two IPC clients that talk over a network.
//!
//! Each client is a real [`ClientCore`], with real crypto providers. The model owns only what is
//! outside the code:
//! - the network: one queue of frames per direction, and the writes that wait for the backend;
//! - the faults: failed writes, writes that fail after sending, lost frames, and clients that halt;
//! - the timers: which started timer fires next;
//! - the apps: each client works through a script of API calls, one call at a time, at any point.
//!
//! Each step passes one event to a core and performs the actions that come back, as the driver
//! does. The model checker tries every [`Choice`] in every state it reaches, and evaluates the
//! rules of `tests/properties.rs`, listed in [`ClientModel::properties`].
//!
//! A configuration can be as small as two Noise providers with fake keys and a few one-byte sends,
//! or as large as every kind of API call with every fault.

use std::{collections::VecDeque, fmt::Debug, hash::Hash};

use serde::{Deserialize, Serialize};
use stateright::{Model, Property};

use super::{
    super::properties::{
        SendOutcome, a_stopped_client_delivers_nothing, a_stopped_client_writes_nothing,
        delivered_in_send_order, every_call_completes, every_call_completes_at_most_once,
        every_received_message_was_sent, expired_messages_are_never_delivered, keys_agree,
        no_one_sided_session, no_send_waits, rpc_responses_reach_only_their_requester,
        succeeded_sends_are_delivered,
    },
    fake_crypto::FakeCrypto,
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
        crypto_provider::{
            no_encryption::NoEncryptionCryptoProvider,
            noise::{NoiseCryptoProvider, NoiseSessionState},
        },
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

pub(crate) fn other(client: usize) -> usize {
    1 - client
}

// ------------------------------------------------------------------------------------------------
// The apps' scripts.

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

/// `count` one-byte sends from `client`: A sends 1, 2, 3, and B sends 11, 12, 13, so that a
/// delivered payload shows who sent it and in which order. One byte and no topic, because the fake
/// keys carry no more.
pub(crate) fn byte_sends(client: usize, count: u8) -> Vec<ApiCall> {
    (0..count)
        .map(|id| ApiCall::Send {
            payload: vec![payload(client, id)],
            topic: None,
        })
        .collect()
}

/// The payload of `client`'s one-byte send `id` (see [`byte_sends`]).
pub(crate) fn payload(client: usize, id: SendId) -> u8 {
    (client as u8) * 10 + id + 1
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

// ------------------------------------------------------------------------------------------------
// The crypto providers the model runs.

/// A crypto provider that the model can hold, and what the rules need to see of it.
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
    /// The id of the keys that the provider holds, if it holds keys.
    fn key(&self) -> Option<u8>;
    /// Whether the provider waits for the answer to its own handshake.
    fn is_initiating(&self) -> bool;
    /// How many handshakes the provider started.
    fn handshakes_started(&self) -> u8;
}

impl ModelProtocol for NoiseCryptoProvider<FakeCrypto> {
    fn key(&self) -> Option<u8> {
        match &self.state {
            NoiseSessionState::Responding { transport, .. }
            | NoiseSessionState::Established { transport } => Some(transport.handshake),
            NoiseSessionState::Idle | NoiseSessionState::Initiating { .. } => None,
        }
    }

    fn is_initiating(&self) -> bool {
        matches!(self.state, NoiseSessionState::Initiating { .. })
    }

    fn handshakes_started(&self) -> u8 {
        self.keys.handshakes_started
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

impl ModelProtocol for SmallNoEncryptionCryptoProvider {
    fn key(&self) -> Option<u8> {
        None
    }

    fn is_initiating(&self) -> bool {
        false
    }

    fn handshakes_started(&self) -> u8 {
        0
    }
}

// ------------------------------------------------------------------------------------------------
// The world.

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

/// One client: its core, and what its environment holds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ModelClient<Crypto: ModelProtocol> {
    pub(crate) core: ClientCore<Crypto>,
    /// The index of the next call in the client's script.
    pub(crate) next_api_call: usize,
    /// The client halted: it does nothing more.
    pub(crate) halted: bool,
    /// Writes that the core asked for and the backend has not completed, oldest first.
    pub(crate) pending_writes: VecDeque<(WriteId, ModelMessage)>,
    /// The started timers of the crypto providers, by peer, with the id of their latest start.
    pub(crate) crypto_timers: Vec<(Endpoint, TimerId, Crypto::Timer)>,
    pub(crate) reassembly_timers: Vec<(TimerId, ReassemblyTimeout)>,
    /// RPC requests that the core gave to the handler and that have no response yet.
    pub(crate) handler_requests: VecDeque<(Vec<u8>, Source)>,

    // What the rules look at.
    /// The number of completions of each API call, by call id less one.
    pub(crate) completions: Vec<u8>,
    /// The result of each API call, as text, once it completed.
    pub(crate) results: Vec<Option<String>>,
    /// Each `Send` call of the app: its call id and its message.
    pub(crate) app_sends: Vec<(u64, ModelMessage)>,
    /// How each `Send` call of the app ended, in call order.
    pub(crate) app_send_outcomes: Vec<SendOutcome>,
    /// The response topics of the RPC requests that the app sent.
    pub(crate) requested_response_topics: Vec<String>,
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

impl<Crypto: ModelProtocol> ModelClient<Crypto> {
    fn new(new_provider: fn() -> Crypto) -> Self {
        let mut core = ClientCore::new(new_provider, 0);
        core.handle(CoreEvent::Start);
        Self {
            core,
            next_api_call: 0,
            halted: false,
            pending_writes: VecDeque::new(),
            crypto_timers: Vec::new(),
            reassembly_timers: Vec::new(),
            handler_requests: VecDeque::new(),
            completions: Vec::new(),
            results: Vec::new(),
            app_sends: Vec::new(),
            app_send_outcomes: Vec::new(),
            requested_response_topics: Vec::new(),
            sent: Vec::new(),
            delivered: Vec::new(),
            handled: Vec::new(),
            expired: Vec::new(),
            delivered_fragmented: Vec::new(),
            wrote_while_stopped: false,
            delivered_while_stopped: false,
        }
    }

    /// The crypto provider for `peer`, if the core has one.
    pub(crate) fn provider(&self, peer: usize) -> Option<&Crypto> {
        self.core.crypto_provider(&endpoint(peer))
    }

    /// The id of the keys that this client holds for `peer`.
    pub(crate) fn key(&self, peer: usize) -> Option<u8> {
        self.provider(peer).and_then(Crypto::key)
    }

    /// The messages of the app's `Send` calls.
    pub(crate) fn app_sent(&self) -> Vec<ModelMessage> {
        self.app_sends
            .iter()
            .map(|(_, message)| message.clone())
            .collect()
    }

    /// The delivered messages that came from `sender`'s `Send` calls.
    fn delivered_app_sends(&self, sender: &ModelClient<Crypto>) -> Vec<ModelMessage> {
        let sent = sender.app_sent();
        self.delivered
            .iter()
            .filter(|message| sent.contains(message))
            .cloned()
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ClientWorld<Crypto: ModelProtocol> {
    pub(crate) clients: [ModelClient<Crypto>; 2],
    /// `in_flight_to[c]` holds the frames on their way to client `c`, oldest first.
    pub(crate) in_flight_to: [VecDeque<ModelMessage>; 2],
}

/// One thing that can happen next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Choice {
    /// The client's app makes its next API call.
    ApiCall(usize),
    /// The client's backend completes the oldest pending write. A frame to the other client goes
    /// on the network; a frame to the unreachable endpoint fails as unreachable.
    WriteCompletes(usize),
    /// The client's backend fails the oldest pending write. The frame does not go out.
    WriteFails(usize),
    /// The client's backend puts the oldest pending write on the network but reports a failure.
    WriteFailsAfterSending(usize),
    /// The client reads the oldest frame on its way to it.
    Receives(usize),
    /// The network loses the oldest frame on its way to the client.
    NetworkLoses(usize),
    /// The client's crypto provider timer at this index of its list fires.
    CryptoTimerFires(usize, usize),
    /// The client's reassembly timer at this index of its list fires.
    ReassemblyTimerFires(usize, usize),
    /// The client's RPC handler answers the oldest request.
    HandlerResponds(usize),
    /// The client's app stops the client and does nothing more. Its pending writes are cut: they
    /// never report a result.
    Halts(usize),
}

#[derive(Clone)]
pub(crate) struct ClientModel<Crypto> {
    pub(crate) new_provider: [fn() -> Crypto; 2],
    pub(crate) scripts: [Vec<ApiCall>; 2],
    pub(crate) write_failures: bool,
    /// A write can report a failure although its frame went out. A backend must not do this; the
    /// option shows what breaks if one does.
    pub(crate) writes_fail_after_sending: bool,
    pub(crate) lossy_network: bool,
    /// The crypto providers' timers can fire. Reassembly timers always can.
    pub(crate) crypto_timers: bool,
    /// An app can halt its client at any time.
    pub(crate) halts: bool,
}

impl ClientModel<NoiseCryptoProvider<FakeCrypto>> {
    /// Two clients with Noise providers with fake keys, and the given scripts. Timers can fire; no
    /// other fault.
    pub(crate) fn noise(scripts: [Vec<ApiCall>; 2]) -> Self {
        Self::with_providers(
            [
                || NoiseCryptoProvider::new(FakeCrypto::new(0)),
                || NoiseCryptoProvider::new(FakeCrypto::new(1)),
            ],
            scripts,
            true,
        )
    }
}

impl ClientModel<SmallNoEncryptionCryptoProvider> {
    /// Two clients without encryption, and the given scripts. No fault.
    pub(crate) fn no_encryption(scripts: [Vec<ApiCall>; 2]) -> Self {
        Self::with_providers(
            [
                SmallNoEncryptionCryptoProvider::default,
                SmallNoEncryptionCryptoProvider::default,
            ],
            scripts,
            false,
        )
    }
}

impl<Crypto> ClientModel<Crypto> {
    fn with_providers(
        new_provider: [fn() -> Crypto; 2],
        scripts: [Vec<ApiCall>; 2],
        crypto_timers: bool,
    ) -> Self {
        Self {
            new_provider,
            scripts,
            write_failures: false,
            writes_fail_after_sending: false,
            lossy_network: false,
            crypto_timers,
            halts: false,
        }
    }
}

// The names of the properties, for the tests that assert which ones fail or are reached.
pub(crate) const DELIVERED_IN_SEND_ORDER: &str = "delivered_in_send_order";
pub(crate) const OK_SENDS_ARE_DELIVERED: &str = "succeeded_sends_are_delivered_once_settled";
pub(crate) const KEYS_AGREE: &str = "keys_agree_once_settled";
pub(crate) const NO_ONE_SIDED_SESSION: &str = "no_one_sided_session_once_settled";
pub(crate) const NO_SEND_WAITS: &str = "no_send_waits_once_settled";
pub(crate) const COMPLETES_AT_MOST_ONCE: &str = "every_call_completes_at_most_once";
pub(crate) const COMPLETES_ONCE_SETTLED: &str = "every_call_completes_once_settled";
pub(crate) const STOPPED_WRITES_NOTHING: &str = "a_stopped_client_writes_nothing";
pub(crate) const STOPPED_DELIVERS_NOTHING: &str = "a_stopped_client_delivers_nothing";
pub(crate) const DELIVERED_WAS_SENT: &str = "every_received_message_was_sent";
pub(crate) const RESPONSE_TO_REQUESTER: &str = "rpc_responses_reach_only_their_requester";
pub(crate) const EXPIRED_NEVER_DELIVERED: &str = "expired_messages_are_never_delivered";
pub(crate) const BOTH_DELIVER_EVERYTHING: &str = "sometimes_both_deliver_every_send";
pub(crate) const BOTH_INITIATING: &str = "sometimes_both_initiating";
pub(crate) const BOTH_HANDSHAKE_AND_DELIVER: &str =
    "sometimes_both_start_a_handshake_and_deliver_every_send";
pub(crate) const FRAGMENT_REACHED: &str = "sometimes_a_fragmented_message_is_delivered";
pub(crate) const EXPIRY_REACHED: &str = "sometimes_an_incomplete_message_expires";
pub(crate) const RPC_REACHED: &str = "sometimes_an_rpc_response_is_delivered";

impl<Crypto: ModelProtocol> ClientModel<Crypto> {
    /// Whether nothing more happens until an app makes a call: for each client that did not halt,
    /// no frame is on its way to it, no write waits, no RPC request waits for its handler, and no
    /// timer can fire.
    pub(crate) fn is_settled(&self, world: &ClientWorld<Crypto>) -> bool {
        [A, B].iter().all(|&client| {
            let model_client = &world.clients[client];
            model_client.halted
                || (world.in_flight_to[client].is_empty()
                    && model_client.pending_writes.is_empty()
                    && model_client.handler_requests.is_empty()
                    && model_client.reassembly_timers.is_empty()
                    && (!self.crypto_timers || model_client.crypto_timers.is_empty()))
        })
    }

    /// Whether each client delivered every message of the other client's `Send` calls.
    fn both_deliver_every_send(&self, world: &ClientWorld<Crypto>) -> bool {
        [A, B].iter().all(|&client| {
            let sends = self.scripts[other(client)]
                .iter()
                .filter(|call| matches!(call, ApiCall::Send { .. }))
                .count();
            world.clients[client]
                .delivered_app_sends(&world.clients[other(client)])
                .len()
                == sends
        })
    }

    /// Passes `event` to `client`'s core and performs the actions it returns, as the driver
    /// does. `fragment` is the id of the fragment that the event carries, if it carries one.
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
                    let outcome = if result.is_ok() {
                        SendOutcome::Succeeded
                    } else {
                        SendOutcome::Failed
                    };
                    if let Some(index) = model_client
                        .app_sends
                        .iter()
                        .position(|(id, _)| *id == call)
                    {
                        model_client.app_send_outcomes[index] = outcome;
                    }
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

    /// Starts an API call of `client` that sends `message`.
    fn send(world: &mut ClientWorld<Crypto>, client: usize, message: OutgoingMessage) -> u64 {
        let model_client = &mut world.clients[client];
        let call = new_call(model_client);
        model_client.sent.push(message.clone().into());
        Self::handle(world, client, CoreEvent::Send { call, message }, None);
        call
    }

    /// Makes `client`'s API call `call`.
    fn api_call(&self, world: &mut ClientWorld<Crypto>, client: usize, call: ApiCall) {
        match call {
            ApiCall::Send { payload, topic } => {
                let message = OutgoingMessage {
                    payload,
                    destination: endpoint(other(client)),
                    topic,
                };
                let model_client = &mut world.clients[client];
                let id = model_client.completions.len() as u64 + 1;
                model_client.app_sends.push((id, message.clone().into()));
                model_client.app_send_outcomes.push(SendOutcome::Waiting);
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
                let event = CoreEvent::Broadcast {
                    call,
                    endpoints,
                    payload,
                    topic: None,
                };
                Self::handle(world, client, event, None);
            }
            ApiCall::Request { id } => {
                world.clients[client]
                    .requested_response_topics
                    .push(response_topic(client, id));
                Self::send(world, client, request_message(client, id));
            }
            ApiCall::Stop => Self::handle(world, client, CoreEvent::Stop, None),
            ApiCall::Start => Self::handle(world, client, CoreEvent::Start, None),
        }
    }

    /// Completes `client`'s oldest pending write. `sent` puts the frame on the network, unless it
    /// goes to the unreachable endpoint; `ok` is what the backend reports.
    fn complete_write(world: &mut ClientWorld<Crypto>, client: usize, sent: bool, ok: bool) {
        let Some((write, message)) = world.clients[client].pending_writes.pop_front() else {
            return;
        };
        let reachable = message.destination == endpoint(other(client));
        if sent && reachable {
            world.in_flight_to[other(client)].push_back(message);
        }
        let result = match (ok, reachable || !sent) {
            (false, _) => Err(ErrorKind::Other),
            (true, true) => Ok(()),
            (true, false) => Err(ErrorKind::Unreachable),
        };
        Self::handle(
            world,
            client,
            CoreEvent::WriteCompleted { write, result },
            None,
        );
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

fn is_fragment_topic(topic: &Option<String>) -> bool {
    topic
        .as_deref()
        .is_some_and(|topic| topic.starts_with("IpcFragment"))
}

impl<Crypto: ModelProtocol> Model for ClientModel<Crypto> {
    type State = ClientWorld<Crypto>;
    type Action = Choice;

    fn init_states(&self) -> Vec<ClientWorld<Crypto>> {
        vec![ClientWorld {
            clients: [
                ModelClient::new(self.new_provider[A]),
                ModelClient::new(self.new_provider[B]),
            ],
            in_flight_to: [VecDeque::new(), VecDeque::new()],
        }]
    }

    fn actions(&self, world: &ClientWorld<Crypto>, choices: &mut Vec<Choice>) {
        for client in [A, B] {
            let model_client = &world.clients[client];
            if model_client.halted {
                continue;
            }
            if self.halts {
                choices.push(Choice::Halts(client));
            }
            if model_client.next_api_call < self.scripts[client].len() {
                choices.push(Choice::ApiCall(client));
            }
            if !model_client.pending_writes.is_empty() {
                choices.push(Choice::WriteCompletes(client));
                if self.write_failures {
                    choices.push(Choice::WriteFails(client));
                }
                if self.writes_fail_after_sending {
                    choices.push(Choice::WriteFailsAfterSending(client));
                }
            }
            if !world.in_flight_to[client].is_empty() {
                choices.push(Choice::Receives(client));
                if self.lossy_network {
                    choices.push(Choice::NetworkLoses(client));
                }
            }
            if self.crypto_timers {
                for index in 0..model_client.crypto_timers.len() {
                    choices.push(Choice::CryptoTimerFires(client, index));
                }
            }
            for index in 0..model_client.reassembly_timers.len() {
                choices.push(Choice::ReassemblyTimerFires(client, index));
            }
            if !model_client.handler_requests.is_empty() {
                choices.push(Choice::HandlerResponds(client));
            }
        }
    }

    fn next_state(
        &self,
        last: &ClientWorld<Crypto>,
        choice: Choice,
    ) -> Option<ClientWorld<Crypto>> {
        let mut world = last.clone();
        match choice {
            Choice::ApiCall(client) => {
                let call = self.scripts[client][world.clients[client].next_api_call].clone();
                world.clients[client].next_api_call += 1;
                self.api_call(&mut world, client, call);
            }
            Choice::WriteCompletes(client) => Self::complete_write(&mut world, client, true, true),
            Choice::WriteFails(client) => Self::complete_write(&mut world, client, false, false),
            Choice::WriteFailsAfterSending(client) => {
                Self::complete_write(&mut world, client, true, false)
            }
            Choice::Receives(client) => {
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
            Choice::NetworkLoses(client) => {
                world.in_flight_to[client].pop_front()?;
            }
            Choice::CryptoTimerFires(client, index) => {
                let (peer, id, timer) = world.clients[client].crypto_timers.remove(index);
                let event = CoreEvent::TimerFired {
                    timer: ClientTimer::Peer { peer, timer },
                    id,
                };
                Self::handle(&mut world, client, event, None);
            }
            Choice::ReassemblyTimerFires(client, index) => {
                let model_client = &mut world.clients[client];
                let (id, timeout) = model_client.reassembly_timers.remove(index);
                let before = model_client.core.incomplete_messages();
                let event = CoreEvent::TimerFired {
                    timer: ClientTimer::Reassembly(timeout),
                    id,
                };
                Self::handle(&mut world, client, event, None);
                let model_client = &mut world.clients[client];
                let after = model_client.core.incomplete_messages();
                model_client
                    .expired
                    .extend(before.into_iter().filter(|key| !after.contains(key)));
            }
            Choice::HandlerResponds(client) => {
                let (payload, from) = world.clients[client].handler_requests.pop_front()?;
                let request = RpcRequestPayload::from_slice(payload).expect("a model request");
                let response = rpc_response(&request, from, Ok(Box::new(PONG.to_owned())))
                    .expect("a response");
                Self::send(&mut world, client, response);
            }
            Choice::Halts(client) => {
                let model_client = &mut world.clients[client];
                model_client.pending_writes.clear();
                model_client.handler_requests.clear();
                Self::handle(&mut world, client, CoreEvent::Stop, None);
                let model_client = &mut world.clients[client];
                model_client.halted = true;
                model_client.crypto_timers.clear();
                model_client.reassembly_timers.clear();
            }
        }
        Some(world)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        type World<Crypto> = ClientWorld<Crypto>;
        vec![
            // Two peers that send to each other.
            Property::always(DELIVERED_IN_SEND_ORDER, |_, world: &World<Crypto>| {
                [A, B].iter().all(|&client| {
                    let sender = &world.clients[other(client)];
                    delivered_in_send_order(
                        &sender.app_sent(),
                        &world.clients[client].delivered_app_sends(sender),
                    )
                })
            }),
            Property::always(
                OK_SENDS_ARE_DELIVERED,
                |model: &Self, world: &World<Crypto>| {
                    !model.is_settled(world)
                        || [A, B].iter().all(|&client| {
                            let sender = &world.clients[client];
                            succeeded_sends_are_delivered(
                                &sender.app_sent(),
                                &sender.app_send_outcomes,
                                &world.clients[other(client)].delivered,
                            )
                        })
                },
            ),
            Property::always(KEYS_AGREE, |model: &Self, world: &World<Crypto>| {
                !model.is_settled(world)
                    || keys_agree(world.clients[A].key(B), world.clients[B].key(A))
            }),
            Property::always(
                NO_ONE_SIDED_SESSION,
                |model: &Self, world: &World<Crypto>| {
                    !model.is_settled(world)
                        || no_one_sided_session(&world.clients[A].key(B), &world.clients[B].key(A))
                },
            ),
            Property::always(NO_SEND_WAITS, |model: &Self, world: &World<Crypto>| {
                !model.is_settled(world)
                    || world
                        .clients
                        .iter()
                        .all(|client| no_send_waits(&client.app_send_outcomes))
            }),
            // Two clients with their API calls.
            Property::always(COMPLETES_AT_MOST_ONCE, |_, world: &World<Crypto>| {
                world
                    .clients
                    .iter()
                    .all(|client| every_call_completes_at_most_once(&client.completions))
            }),
            Property::always(
                COMPLETES_ONCE_SETTLED,
                |model: &Self, world: &World<Crypto>| {
                    !model.is_settled(world)
                        || world
                            .clients
                            .iter()
                            .all(|client| every_call_completes(&client.completions))
                },
            ),
            Property::always(STOPPED_WRITES_NOTHING, |_, world: &World<Crypto>| {
                world
                    .clients
                    .iter()
                    .all(|client| a_stopped_client_writes_nothing(client.wrote_while_stopped))
            }),
            Property::always(STOPPED_DELIVERS_NOTHING, |_, world: &World<Crypto>| {
                world
                    .clients
                    .iter()
                    .all(|client| a_stopped_client_delivers_nothing(client.delivered_while_stopped))
            }),
            Property::always(DELIVERED_WAS_SENT, |_, world: &World<Crypto>| {
                [A, B].iter().all(|&client| {
                    let receiver = &world.clients[client];
                    let received: Vec<_> =
                        receiver.delivered.iter().chain(&receiver.handled).collect();
                    let sent: Vec<_> = world.clients[other(client)].sent.iter().collect();
                    every_received_message_was_sent(&sent, &received)
                })
            }),
            Property::always(RESPONSE_TO_REQUESTER, |_, world: &World<Crypto>| {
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
            Property::always(EXPIRED_NEVER_DELIVERED, |_, world: &World<Crypto>| {
                world.clients.iter().all(|client| {
                    expired_messages_are_never_delivered(
                        &client.expired,
                        &client.delivered_fragmented,
                    )
                })
            }),
            // The properties below check that the model reaches the interesting states at all.
            Property::sometimes(
                BOTH_DELIVER_EVERYTHING,
                |model: &Self, world: &World<Crypto>| model.both_deliver_every_send(world),
            ),
            Property::sometimes(BOTH_INITIATING, |_, world: &World<Crypto>| {
                [A, B].iter().all(|&client| {
                    world.clients[client]
                        .provider(other(client))
                        .is_some_and(Crypto::is_initiating)
                })
            }),
            Property::sometimes(
                BOTH_HANDSHAKE_AND_DELIVER,
                |model: &Self, world: &World<Crypto>| {
                    [A, B].iter().all(|&client| {
                        world.clients[client]
                            .provider(other(client))
                            .is_some_and(|provider| provider.handshakes_started() > 0)
                    }) && model.both_deliver_every_send(world)
                },
            ),
            Property::sometimes(FRAGMENT_REACHED, |_, world: &World<Crypto>| {
                world
                    .clients
                    .iter()
                    .any(|client| !client.delivered_fragmented.is_empty())
            }),
            Property::sometimes(EXPIRY_REACHED, |_, world: &World<Crypto>| {
                world
                    .clients
                    .iter()
                    .any(|client| !client.expired.is_empty())
            }),
            Property::sometimes(RPC_REACHED, |_, world: &World<Crypto>| {
                world.clients.iter().any(|client| {
                    client.delivered.iter().any(|message| {
                        message
                            .topic
                            .as_deref()
                            .is_some_and(|topic| topic.starts_with(RPC_RESPONSE_PAYLOAD_TYPE_NAME))
                    })
                })
            }),
        ]
    }
}

/// A one-line description of a world, for printed traces.
pub(crate) fn describe<Crypto: ModelProtocol>(world: &ClientWorld<Crypto>) -> String {
    let client = |index: usize| {
        let model_client = &world.clients[index];
        format!(
            "{} key {:?} writes {} sends {:?} delivered {:?}{}",
            ["A", "B"][index],
            model_client.key(other(index)),
            model_client.pending_writes.len(),
            model_client.results,
            model_client
                .delivered
                .iter()
                .map(|message| message.payload.clone())
                .collect::<Vec<_>>(),
            if model_client.halted { " halted" } else { "" },
        )
    };
    format!(
        "{} | {} | in flight to A {} to B {}",
        client(A),
        client(B),
        world.in_flight_to[A].len(),
        world.in_flight_to[B].len()
    )
}

/// Applies `choices` in order, from the initial world, and prints the world after each one.
/// Panics if a choice is not possible in the state it meets.
pub(crate) fn apply_choices<Crypto: ModelProtocol>(
    model: &ClientModel<Crypto>,
    choices: &[Choice],
) -> ClientWorld<Crypto> {
    let mut world = model.init_states().remove(0);
    for (number, &choice) in choices.iter().enumerate() {
        let mut possible = Vec::new();
        model.actions(&world, &mut possible);
        assert!(
            possible.contains(&choice),
            "choice {}: {choice:?} is not possible",
            number + 1
        );
        world = model.next_state(&world, choice).expect("next state");
        println!(
            "{:>2}. {:<28} {}",
            number + 1,
            format!("{choice:?}"),
            describe(&world)
        );
    }
    world
}
