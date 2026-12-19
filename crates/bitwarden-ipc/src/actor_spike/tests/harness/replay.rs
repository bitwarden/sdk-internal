//! Model paths replayed through two real [`CoreIpcClient`]s over a [`ReplayNetwork`].
//!
//! A path is a list of [`Choice`]s of the model. The replay applies each choice to the model, and
//! does the same thing to the real clients with [`apply_to_clients`]: that one function is the
//! whole map from model choices to `IpcClient` calls, network steps, and test hooks. At the end,
//! [`Replay::assert_matches`] asserts that the clients show what the model shows: the result of
//! every API call, what each subscription got, each client's whole core, and the frames in flight.
//! It also evaluates the rules of `tests/properties.rs` on what the clients show, and asserts the
//! same results as on the model.
//!
//! The real client writes to the backend as soon as its core asks, so a replayable path completes
//! a client's writes right after the choice that caused them ([`replayable_paths`]). The network
//! takes the outcome of each write from a script that [`Replay::start`] builds from the path.

use std::{collections::VecDeque, time::Duration};

use bitwarden_threading::cancellation_token::CancellationToken;
use stateright::Model;
use tokio::task::JoinHandle;

use super::{
    super::properties::{
        SendOutcome, delivered_in_send_order, keys_agree, no_one_sided_session, no_send_waits,
        rpc_responses_reach_only_their_requester, succeeded_sends_are_delivered,
    },
    model::{
        A, ApiCall, B, Choice, ClientModel, ClientWorld, ModelMessage, ModelProtocol, PONG, Ping,
        describe, other, request_message, response_topic,
    },
    replay_network::{ReplayBackend, ReplayNetwork, WriteOutcome, endpoint},
};
use crate::{
    BroadcastError, BroadcastGroup, EndpointSendResult, IpcClient, IpcClientExt,
    IpcClientSubscription, OutgoingMessage, RpcHandler, SendError,
    actor_spike::client::driver::CoreIpcClient, rpc::exec::handler::RpcRequestInfo,
};

/// Does to the real clients what `choice` does to the model. `world` is the model's world before
/// the choice, and `call` is the id that the model gave the API call that `choice` starts, if it
/// starts one.
///
/// | Model choice                 | What the test does                                          |
/// | ---------------------------- | ----------------------------------------------------------- |
/// | `ApiCall`, a `Send`          | `IpcClient::send`, in its own task                          |
/// | `ApiCall`, a `Broadcast`     | `IpcClient::broadcast`, in its own task                     |
/// | `ApiCall`, a `Request`       | `IpcClient::send` of the request message, in its own task   |
/// | `ApiCall`, a `Start`         | `IpcClient::start`, then `IpcClient::subscribe`             |
/// | `ApiCall`, a `Stop`, `Halts` | cancels the client's cancellation token                    |
/// | `WriteCompletes`, `WriteFails`, `WriteFailsAfterSending` | nothing: the client wrote at once, and the network took the outcome from the script |
/// | `Receives`                   | the network hands the oldest frame to the client            |
/// | `NetworkLoses`               | the network drops the oldest frame                          |
/// | `CryptoTimerFires`, `ReassemblyTimerFires` | `CoreIpcClient::fire_timer` with the model's timer id |
/// | `HandlerResponds`            | nothing: the client ran its registered RPC handler at once  |
async fn apply_to_clients<Crypto: ModelProtocol>(
    replay: &mut Replay<Crypto>,
    world: &ClientWorld<Crypto>,
    model: &ClientModel<Crypto>,
    choice: Choice,
    call: u64,
) {
    match choice {
        Choice::ApiCall(client) => {
            let api_call = model.scripts[client][world.clients[client].next_api_call].clone();
            replay.api_call(client, api_call, call).await;
        }
        Choice::Halts(client) => replay.cancellation_tokens[client].cancel(),
        Choice::WriteCompletes(_) | Choice::WriteFails(_) | Choice::WriteFailsAfterSending(_) => {}
        Choice::Receives(client) => {
            assert!(replay.network.deliver_next(client), "a frame is in flight")
        }
        Choice::NetworkLoses(client) => {
            assert!(replay.network.lose_next(client), "a frame is in flight")
        }
        Choice::CryptoTimerFires(client, index) => {
            let (_, id, _) = world.clients[client].crypto_timers[index];
            assert!(replay.clients[client].fire_timer(id), "the timer waits");
        }
        Choice::ReassemblyTimerFires(client, index) => {
            let (id, _) = world.clients[client].reassembly_timers[index];
            assert!(replay.clients[client].fire_timer(id), "the timer waits");
        }
        Choice::HandlerResponds(_) => {}
    }
}

/// Applies `path` to the model and to two real clients, then asserts that they agree.
pub(crate) async fn replay<Crypto: ModelProtocol>(model: &ClientModel<Crypto>, path: &[Choice]) {
    let mut world = model.init_states().remove(0);
    let mut replay = Replay::start(model, path).await;
    for &choice in path {
        let next = model.next_state(&world, choice).expect("possible");
        // An API call that the choice starts has the newest call id in the model.
        let call = match choice {
            Choice::ApiCall(client) => next.clients[client].results.len() as u64,
            _ => 0,
        };
        apply_to_clients(&mut replay, &world, model, choice, call).await;
        world = next;
        // The tokio clock is paused, so this returns only once every task of the clients is idle.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    replay.assert_matches(model, &world, path).await;
}

/// Every path from the initial world with `depth` choices (more while writes or handler requests
/// are pending, fewer if nothing more can happen), that the real clients can follow.
pub(crate) fn replayable_paths<Crypto: ModelProtocol>(
    model: &ClientModel<Crypto>,
    depth: usize,
) -> Vec<Vec<Choice>> {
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
fn is_replayable<Crypto: ModelProtocol>(world: &ClientWorld<Crypto>, choice: Choice) -> bool {
    use Choice::*;
    if let Some(writing) = [A, B]
        .into_iter()
        .find(|&client| !world.clients[client].pending_writes.is_empty())
    {
        return matches!(
            choice,
            WriteCompletes(c) | WriteFails(c) | WriteFailsAfterSending(c) if c == writing
        );
    }
    if let Some(handling) = [A, B]
        .into_iter()
        .find(|&client| !world.clients[client].handler_requests.is_empty())
    {
        return choice == HandlerResponds(handling);
    }
    true
}

/// Answers every [`Ping`] with [`PONG`], as the model's handler does.
struct PingHandler;

impl RpcHandler for PingHandler {
    type Request = Ping;

    async fn handle(&self, _request: Ping, _info: RpcRequestInfo) -> String {
        PONG.to_owned()
    }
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

/// Two started clients on a replay network, and what the test holds of them.
struct Replay<Crypto: ModelProtocol> {
    network: ReplayNetwork,
    clients: [CoreIpcClient<ReplayBackend, Crypto>; 2],
    cancellation_tokens: [CancellationToken; 2],
    /// Every subscription of each client, one per start.
    subscriptions: [Vec<IpcClientSubscription>; 2],
    /// Each app call with the id that the model gave it, and whether it is a `Send`.
    calls: [Vec<(u64, AppCall, Option<ModelMessage>)>; 2],
    /// The response topics of the RPC requests that each client sent.
    requested_response_topics: [Vec<String>; 2],
}

impl<Crypto: ModelProtocol> Replay<Crypto> {
    async fn start(model: &ClientModel<Crypto>, path: &[Choice]) -> Self {
        let mut write_outcomes = [VecDeque::new(), VecDeque::new()];
        for choice in path {
            match *choice {
                Choice::WriteCompletes(client) => {
                    write_outcomes[client].push_back(WriteOutcome::Sent)
                }
                Choice::WriteFails(client) => {
                    write_outcomes[client].push_back(WriteOutcome::Failed)
                }
                Choice::WriteFailsAfterSending(client) => {
                    write_outcomes[client].push_back(WriteOutcome::FailedAfterSending)
                }
                _ => {}
            }
        }
        let network = ReplayNetwork::new(write_outcomes);
        let clients = [
            CoreIpcClient::with_manual_timers(network.backend(A), model.new_provider[A]),
            CoreIpcClient::with_manual_timers(network.backend(B), model.new_provider[B]),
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
        let (app_call, sent) = match api_call {
            ApiCall::Send { payload, topic } => {
                let message = OutgoingMessage {
                    payload,
                    destination: endpoint(other(client)),
                    topic,
                };
                let sent = ModelMessage::from(message.clone());
                let task = tokio::spawn(async move { handle.send(message).await });
                (AppCall::Send(task), Some(sent))
            }
            ApiCall::Request { id } => {
                self.requested_response_topics[client].push(response_topic(client, id));
                let message = request_message(client, id);
                (
                    AppCall::Send(tokio::spawn(async move { handle.send(message).await })),
                    None,
                )
            }
            ApiCall::Broadcast { payload } => {
                let task = tokio::spawn(async move {
                    handle
                        .broadcast(BroadcastGroup::AllBrowserForeground, payload, None)
                        .await
                });
                (AppCall::Broadcast(task), None)
            }
            ApiCall::Stop => return self.cancellation_tokens[client].cancel(),
            ApiCall::Start => {
                let token = CancellationToken::new();
                handle.start(Some(token.clone())).await.expect("starts");
                self.cancellation_tokens[client] = token;
                let subscription = handle.subscribe(None).await.expect("started");
                return self.subscriptions[client].push(subscription);
            }
        };
        self.calls[client].push((call, app_call, sent));
    }

    /// Asserts that the clients show what the model shows, and that the rules give the same
    /// results on both.
    async fn assert_matches(
        mut self,
        model: &ClientModel<Crypto>,
        world: &ClientWorld<Crypto>,
        path: &[Choice],
    ) {
        let context = || format!("path {path:?}\nmodel: {}", describe(world));
        let mut observed = Observed::default();
        for client in [A, B] {
            let model_client = &world.clients[client];
            for (call, app_call, sent) in std::mem::take(&mut self.calls[client]) {
                let result = app_call.result().await;
                if let Some(sent) = sent {
                    observed.app_sent[client].push(sent);
                    observed.app_send_outcomes[client].push(match &result {
                        None => SendOutcome::Waiting,
                        Some(result) if result == "Ok(())" => SendOutcome::Succeeded,
                        Some(_) => SendOutcome::Failed,
                    });
                }
                assert_eq!(
                    result,
                    model_client.results[call as usize - 1],
                    "client {client} call {call}\n{}",
                    context()
                );
            }

            for subscription in &mut self.subscriptions[client] {
                while let Ok(message) = subscription.receiver.try_recv() {
                    observed.delivered[client].push(ModelMessage::from(message));
                }
            }
            assert_eq!(
                observed.delivered[client],
                model_client.delivered,
                "client {client} deliveries\n{}",
                context()
            );

            let core = self.clients[client].inspect(|core| core.clone()).await;
            observed.keys[client] = core
                .crypto_provider(&endpoint(other(client)))
                .and_then(Crypto::key);
            assert!(
                core == model_client.core,
                "client {client} core\nclient: {core:?}\nmodel: {:?}\n{}",
                model_client.core,
                context()
            );
            assert_eq!(
                self.network.in_flight(client),
                world.in_flight_to[client].len(),
                "frames in flight to client {client}\n{}",
                context()
            );
            observed.requested_response_topics[client] =
                std::mem::take(&mut self.requested_response_topics[client]);
        }

        let from_model = Observed {
            app_sent: [world.clients[A].app_sent(), world.clients[B].app_sent()],
            app_send_outcomes: [
                world.clients[A].app_send_outcomes.clone(),
                world.clients[B].app_send_outcomes.clone(),
            ],
            delivered: [
                world.clients[A].delivered.clone(),
                world.clients[B].delivered.clone(),
            ],
            keys: [world.clients[A].key(B), world.clients[B].key(A)],
            requested_response_topics: [
                world.clients[A].requested_response_topics.clone(),
                world.clients[B].requested_response_topics.clone(),
            ],
        };
        let settled = model.is_settled(world);
        assert_eq!(
            observed.rules(settled),
            from_model.rules(settled),
            "rules on the clients and on the model\n{}",
            context()
        );
    }
}

/// What the replay can see of both clients from the outside, for the rules.
#[derive(Default)]
struct Observed {
    app_sent: [Vec<ModelMessage>; 2],
    app_send_outcomes: [Vec<SendOutcome>; 2],
    delivered: [Vec<ModelMessage>; 2],
    keys: [Option<u8>; 2],
    requested_response_topics: [Vec<String>; 2],
}

impl Observed {
    /// The rules of `tests/properties.rs` that need only what the replay can see, with their
    /// results. `settled` says whether nothing can change any more.
    fn rules(&self, settled: bool) -> Vec<(&'static str, bool)> {
        let once_settled = |holds: bool| !settled || holds;
        let delivered_app_sends = |client: usize| -> Vec<ModelMessage> {
            self.delivered[client]
                .iter()
                .filter(|message| self.app_sent[other(client)].contains(message))
                .cloned()
                .collect()
        };
        vec![
            (
                "delivered_in_send_order",
                [A, B].iter().all(|&client| {
                    delivered_in_send_order(
                        &self.app_sent[other(client)],
                        &delivered_app_sends(client),
                    )
                }),
            ),
            (
                "succeeded_sends_are_delivered",
                once_settled([A, B].iter().all(|&client| {
                    succeeded_sends_are_delivered(
                        &self.app_sent[client],
                        &self.app_send_outcomes[client],
                        &self.delivered[other(client)],
                    )
                })),
            ),
            (
                "keys_agree",
                once_settled(keys_agree(self.keys[A], self.keys[B])),
            ),
            (
                "no_one_sided_session",
                once_settled(no_one_sided_session(&self.keys[A], &self.keys[B])),
            ),
            (
                "no_send_waits",
                once_settled(
                    self.app_send_outcomes
                        .iter()
                        .all(|outcomes| no_send_waits(outcomes)),
                ),
            ),
            (
                "rpc_responses_reach_only_their_requester",
                [A, B].iter().all(|&client| {
                    rpc_responses_reach_only_their_requester(
                        &self.requested_response_topics[client],
                        self.delivered[client]
                            .iter()
                            .map(|message| message.topic.as_deref()),
                    )
                }),
            ),
        ]
    }
}
