//! [`ClientModel`] paths replayed through two [`CoreIpcClient`]s over a [`ReplayNetwork`].
//!
//! The replay applies each choice to the model and does the same thing to the clients through
//! the public API: an API call becomes `IpcClient::send`, `IpcClient::broadcast`, a start, or a
//! stop; a frame is handed over by the network; a reassembly timer is fired on demand; the RPC
//! handler is a real registered handler. At the end, it asserts that:
//! - every API call has the model's result, or still waits;
//! - each client's subscriptions got the model's messages, in order;
//! - each client's core is equal to the model's core, field by field;
//! - the same number of frames is in flight in each direction.
//!
//! As for the session replay, the clients write as soon as the core asks, so a replayable path
//! completes a client's writes right after the choice that caused them. The driver runs the RPC
//! handler on its own, so a path also lets the handler answer right away.

use std::{collections::VecDeque, time::Duration};

use bitwarden_threading::cancellation_token::CancellationToken;
use stateright::Model;
use tokio::task::JoinHandle;

use super::{
    super::properties::rpc_responses_reach_only_their_requester,
    client_model::{
        A, ApiCall, B, ClientChoice, ClientModel, ClientWorld, ModelMessage, PONG, Ping,
        SmallNoEncryptionCryptoProvider, request_message, response_topic,
    },
    replay_network::{ReplayBackend, ReplayNetwork, WriteOutcome, endpoint},
};
use crate::{
    BroadcastError, BroadcastGroup, EndpointSendResult, IpcClient, IpcClientExt,
    IpcClientSubscription, OutgoingMessage, RpcHandler, SendError,
    actor_spike::client::driver::CoreIpcClient, rpc::exec::handler::RpcRequestInfo,
};

type Client = CoreIpcClient<ReplayBackend, SmallNoEncryptionCryptoProvider>;

/// Answers every [`Ping`] with [`PONG`], as the model's handler does.
struct PingHandler;

impl RpcHandler for PingHandler {
    type Request = Ping;

    async fn handle(&self, _request: Ping, _info: RpcRequestInfo) -> String {
        PONG.to_owned()
    }
}

/// Every path with `depth` choices (more while writes or handler requests are pending, fewer if
/// nothing more can happen), in which each client's writes complete, and its handler answers,
/// right after the choice that caused them.
pub(crate) fn replayable_paths(
    model: &ClientModel<SmallNoEncryptionCryptoProvider>,
    depth: usize,
) -> Vec<Vec<ClientChoice>> {
    let mut paths = Vec::new();
    let mut stack = vec![(model.init_states().remove(0), Vec::new())];
    while let Some((world, path)) = stack.pop() {
        let mut choices = Vec::new();
        model.actions(&world, &mut choices);
        choices.retain(|choice| is_replayable(&world, *choice));
        let busy = world
            .clients
            .iter()
            .any(|client| !client.pending_writes.is_empty() || !client.handler_requests.is_empty());
        if (path.len() >= depth && !busy) || choices.is_empty() {
            paths.push(path);
            continue;
        }
        for choice in choices {
            let next = model
                .next_state(&world, choice)
                .expect("the choice is possible");
            let mut next_path = path.clone();
            next_path.push(choice);
            stack.push((next, next_path));
        }
    }
    paths
}

/// While a client has writes pending, only the completion of its oldest write can come next.
/// Then, while its handler has a request, only the handler's answer can come next.
fn is_replayable(
    world: &ClientWorld<SmallNoEncryptionCryptoProvider>,
    choice: ClientChoice,
) -> bool {
    use ClientChoice::*;
    if let Some(writing) = [A, B]
        .into_iter()
        .find(|&client| !world.clients[client].pending_writes.is_empty())
    {
        return matches!(choice, WriteCompletes(c) | WriteFails(c) if c == writing);
    }
    if let Some(handling) = [A, B]
        .into_iter()
        .find(|&client| !world.clients[client].handler_requests.is_empty())
    {
        return choice == HandlerResponds(handling);
    }
    true
}

/// An API call that the app started, as a task.
enum AppCall {
    Send(JoinHandle<Result<(), SendError>>),
    Broadcast(JoinHandle<Result<Vec<EndpointSendResult>, BroadcastError>>),
}

impl AppCall {
    /// The call's result as the model writes it, or `None` if the call still waits.
    async fn result(self) -> Option<String> {
        match self {
            AppCall::Send(task) if task.is_finished() => {
                Some(format!("{:?}", task.await.expect("no panic")))
            }
            AppCall::Broadcast(task) if task.is_finished() => Some(format!(
                "{:?}",
                task.await.expect("no panic").expect("the group resolves")
            )),
            _ => None,
        }
    }
}

struct Replay {
    network: ReplayNetwork,
    clients: [Client; 2],
    cancellation_tokens: [CancellationToken; 2],
    /// Every subscription of each client, one per start.
    subscriptions: [Vec<IpcClientSubscription>; 2],
    /// Each app call with the id that the model gave it.
    calls: [Vec<(u64, AppCall)>; 2],
    /// The response topics of the RPC requests that each client sent.
    requested_response_topics: [Vec<String>; 2],
}

impl Replay {
    async fn start(path: &[ClientChoice]) -> Self {
        let mut write_outcomes = [VecDeque::new(), VecDeque::new()];
        for choice in path {
            match *choice {
                ClientChoice::WriteCompletes(client) => {
                    write_outcomes[client].push_back(WriteOutcome::Sent)
                }
                ClientChoice::WriteFails(client) => {
                    write_outcomes[client].push_back(WriteOutcome::Failed)
                }
                _ => {}
            }
        }
        let network = ReplayNetwork::new(write_outcomes);
        let clients = [
            Client::with_manual_timers(
                network.backend(A),
                SmallNoEncryptionCryptoProvider::default,
            ),
            Client::with_manual_timers(
                network.backend(B),
                SmallNoEncryptionCryptoProvider::default,
            ),
        ];
        let cancellation_tokens = [CancellationToken::new(), CancellationToken::new()];
        let mut subscriptions = [Vec::new(), Vec::new()];
        for client in [A, B] {
            clients[client].register_rpc_handler(PingHandler).await;
            clients[client]
                .start(Some(cancellation_tokens[client].clone()))
                .await
                .expect("starts");
            subscriptions[client].push(clients[client].subscribe(None).await.expect("started"));
        }
        Self {
            network,
            clients,
            cancellation_tokens,
            subscriptions,
            calls: [Vec::new(), Vec::new()],
            requested_response_topics: [Vec::new(), Vec::new()],
        }
    }

    /// Makes `client`'s API call `api_call`, which the model gave the id `call`.
    async fn api_call(&mut self, client: usize, api_call: ApiCall, call: u64) {
        let handle = self.clients[client].clone();
        let app_call = match api_call {
            ApiCall::Send { payload, topic } => {
                let message = OutgoingMessage {
                    payload,
                    destination: endpoint(1 - client),
                    topic,
                };
                AppCall::Send(tokio::spawn(async move { handle.send(message).await }))
            }
            ApiCall::Request { id } => {
                self.requested_response_topics[client].push(response_topic(client, id));
                let message = request_message(client, id);
                AppCall::Send(tokio::spawn(async move { handle.send(message).await }))
            }
            ApiCall::Broadcast { payload } => AppCall::Broadcast(tokio::spawn(async move {
                handle
                    .broadcast(BroadcastGroup::AllBrowserForeground, payload, None)
                    .await
            })),
            ApiCall::Stop => return self.cancellation_tokens[client].cancel(),
            ApiCall::Start => {
                let token = CancellationToken::new();
                handle.start(Some(token.clone())).await.expect("starts");
                self.cancellation_tokens[client] = token;
                let subscription = handle.subscribe(None).await.expect("started");
                return self.subscriptions[client].push(subscription);
            }
        };
        self.calls[client].push((call, app_call));
    }

    /// Does to the clients what `choice` does to the model.
    fn apply(&mut self, choice: ClientChoice) {
        match choice {
            ClientChoice::ApiCall(_) => unreachable!("see `api_call`"),
            // The client wrote at once, with the outcome from the script.
            ClientChoice::WriteCompletes(_) | ClientChoice::WriteFails(_) => {}
            // The driver ran the handler as soon as the request arrived.
            ClientChoice::HandlerResponds(_) => {}
            ClientChoice::Receives(client) => {
                assert!(self.network.deliver_next(client), "a frame is in flight")
            }
            ClientChoice::NetworkLoses(client) => {
                assert!(self.network.lose_next(client), "a frame is in flight")
            }
            ClientChoice::ReassemblyTimerFires(client, timer) => assert!(
                self.clients[client].fire_reassembly_timer(timer),
                "the client started the timer"
            ),
            ClientChoice::CryptoTimerFires(..) => {
                unreachable!("the crypto provider without encryption starts no timer")
            }
        }
    }

    async fn assert_matches(
        mut self,
        world: &ClientWorld<SmallNoEncryptionCryptoProvider>,
        path: &[ClientChoice],
    ) {
        for client in [A, B] {
            let model_client = &world.clients[client];
            for (call, app_call) in std::mem::take(&mut self.calls[client]) {
                assert_eq!(
                    app_call.result().await,
                    model_client.results[call as usize - 1],
                    "client {client} call {call}\npath {path:?}"
                );
            }

            let mut delivered = Vec::new();
            for subscription in &mut self.subscriptions[client] {
                while let Ok(message) = subscription.receiver.try_recv() {
                    delivered.push(ModelMessage::from(message));
                }
            }
            assert_eq!(
                delivered, model_client.delivered,
                "client {client} deliveries\npath {path:?}"
            );
            // The rules that the replay can evaluate on what the clients show.
            let topics = |messages: &[ModelMessage]| -> Vec<Option<String>> {
                messages
                    .iter()
                    .map(|message| message.topic.clone())
                    .collect()
            };
            let rule = |requested: &[String], delivered: &[Option<String>]| {
                rpc_responses_reach_only_their_requester(
                    requested,
                    delivered.iter().map(Option::as_deref),
                )
            };
            assert_eq!(
                rule(&self.requested_response_topics[client], &topics(&delivered)),
                rule(
                    &model_client.requested_response_topics,
                    &topics(&model_client.delivered)
                ),
                "client {client}: rpc_responses_reach_only_their_requester\npath {path:?}"
            );

            let core = self.clients[client].inspect(|core| core.clone()).await;
            assert!(
                core == model_client.core,
                "client {client} core\nclient: {core:?}\nmodel: {:?}\npath {path:?}",
                model_client.core
            );
            assert_eq!(
                self.network.in_flight(client),
                world.in_flight_to[client].len(),
                "frames in flight to client {client}\npath {path:?}"
            );
        }
    }
}

/// Applies `path` to the model and to two clients, then asserts that they agree.
pub(crate) async fn replay(
    model: &ClientModel<SmallNoEncryptionCryptoProvider>,
    path: &[ClientChoice],
) {
    let mut world = model.init_states().remove(0);
    let mut replay = Replay::start(path).await;
    for &choice in path {
        let api_call = match choice {
            ClientChoice::ApiCall(client) => Some((
                client,
                model.scripts[client][world.clients[client].next_api_call].clone(),
            )),
            _ => None,
        };
        world = model.next_state(&world, choice).expect("possible");
        match api_call {
            // A call that completes gets the newest id in the model.
            Some((client, api_call)) => {
                let call = world.clients[client].results.len() as u64;
                replay.api_call(client, api_call, call).await;
            }
            None => replay.apply(choice),
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    replay.assert_matches(&world, path).await;
}
