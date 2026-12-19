//! Two-peer model paths replayed through two [`CoreIpcClient`]s over a [`ReplayNetwork`].
//!
//! A path is a list of [`Choice`]s of [`TwoPeerModel`]. The replay applies each choice to the
//! model and does the same thing to the clients: an app send becomes `IpcClient::send`, a frame
//! that a peer receives is handed over by the network, a timer is fired on demand. At the end, it
//! asserts that what the clients show matches the model's world:
//! - the result of every send, or that it still waits;
//! - the payloads each client's subscription got, in order;
//! - each client's crypto provider for the other client, compared field by field;
//! - the rules of `tests/properties.rs`, evaluated on what the clients show, give the same result
//!   as on the model.
//!
//! The clients run the Noise crypto provider with fake keys, so that their keys and tie-breaks
//! are the model's. The client writes to the backend as soon as the provider asks, so a replayable
//! path completes a peer's writes right after the choice that caused them. The network takes the
//! outcome of each write from a script built from the path.

use std::{collections::VecDeque, time::Duration};

use bitwarden_threading::cancellation_token::CancellationToken;
use stateright::Model;
use tokio::task::JoinHandle;

use super::{
    super::properties::{
        SendOutcome, delivered_in_send_order, keys_agree, no_one_sided_session, no_send_waits,
        succeeded_sends_are_delivered,
    },
    fake_crypto::{FakeCrypto, HandshakeId},
    replay_network::{ReplayBackend, ReplayNetwork, WriteOutcome, endpoint},
    session_model::{
        A, B,
        Choice::{self, *},
        TwoPeerModel, World, describe, payload,
    },
};
use crate::{
    IpcClient, IpcClientSubscription,
    actor_spike::{
        client::driver::CoreIpcClient,
        crypto_provider::noise::{NoiseCryptoProvider, NoiseSessionState},
        traits::crypto_provider::{SendError as CryptoError, SendId},
    },
    error::{ErrorKind, SendError},
    message::OutgoingMessage,
};

type Client = CoreIpcClient<ReplayBackend, NoiseCryptoProvider<FakeCrypto>>;

/// Every path from the initial world with `depth` choices (more if writes are still pending
/// then, fewer if nothing more can happen), in which each peer's writes complete right after the
/// choice that caused them.
pub(crate) fn replayable_paths(model: &TwoPeerModel, depth: usize) -> Vec<Vec<Choice>> {
    let mut paths = Vec::new();
    let mut stack = vec![(model.init_states().remove(0), Vec::new())];
    while let Some((world, path)) = stack.pop() {
        let mut choices = Vec::new();
        model.actions(&world, &mut choices);
        choices.retain(|choice| is_replayable(&world, *choice));
        // The client completes its writes at once, so a path ends only when the model has no
        // write pending either.
        let writes_pending = world
            .peers
            .iter()
            .any(|peer| !peer.pending_writes.is_empty());
        if (path.len() >= depth && !writes_pending) || choices.is_empty() {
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

/// While a peer has writes pending, only the completion of its oldest write can come next.
fn is_replayable(world: &World, choice: Choice) -> bool {
    let Some(writing) = [A, B]
        .into_iter()
        .find(|&peer| !world.peers[peer].pending_writes.is_empty())
    else {
        return true;
    };
    matches!(
        choice,
        WriteSucceeds(peer) | WriteFails(peer) | WriteFailsAfterSending(peer) if peer == writing
    )
}

/// Two started clients on a replay network, and what the test holds of them.
struct Replay {
    network: ReplayNetwork,
    clients: [Client; 2],
    cancellation_tokens: [CancellationToken; 2],
    subscriptions: [IpcClientSubscription; 2],
    sends: [Vec<JoinHandle<Result<(), SendError>>>; 2],
}

impl Replay {
    async fn start(path: &[Choice]) -> Self {
        let mut write_outcomes = [VecDeque::new(), VecDeque::new()];
        for choice in path {
            match *choice {
                WriteSucceeds(peer) => write_outcomes[peer].push_back(WriteOutcome::Sent),
                WriteFails(peer) => write_outcomes[peer].push_back(WriteOutcome::Failed),
                WriteFailsAfterSending(peer) => {
                    write_outcomes[peer].push_back(WriteOutcome::FailedAfterSending)
                }
                _ => {}
            }
        }
        let network = ReplayNetwork::new(write_outcomes);
        let clients = [
            Client::with_manual_timers(network.backend(A), || {
                NoiseCryptoProvider::new(FakeCrypto::new(0))
            }),
            Client::with_manual_timers(network.backend(B), || {
                NoiseCryptoProvider::new(FakeCrypto::new(1))
            }),
        ];
        let cancellation_tokens = [CancellationToken::new(), CancellationToken::new()];
        for (client, token) in clients.iter().zip(&cancellation_tokens) {
            client.start(Some(token.clone())).await.expect("starts");
        }
        let subscriptions = [
            clients[A].subscribe(None).await.expect("started"),
            clients[B].subscribe(None).await.expect("started"),
        ];
        Self {
            network,
            clients,
            cancellation_tokens,
            subscriptions,
            sends: [Vec::new(), Vec::new()],
        }
    }

    /// Does to the clients what `choice` does to the model, and waits until they are idle.
    async fn apply(&mut self, choice: Choice) {
        match choice {
            AppSends(peer) => {
                let id = self.sends[peer].len() as SendId;
                let client = self.clients[peer].clone();
                let message = OutgoingMessage {
                    payload: vec![payload(peer, id)],
                    destination: endpoint(1 - peer),
                    topic: None,
                };
                self.sends[peer].push(tokio::spawn(async move { client.send(message).await }));
            }
            // The client wrote at once, with the outcome from the script.
            WriteSucceeds(_) | WriteFails(_) | WriteFailsAfterSending(_) => {}
            Receives(peer) => assert!(self.network.deliver_next(peer), "a frame is in flight"),
            NetworkLoses(peer) => assert!(self.network.lose_next(peer), "a frame is in flight"),
            TimerFires(peer) => assert!(
                self.clients[peer].fire_timer(&endpoint(1 - peer)),
                "the client started a timer"
            ),
            AppStops(peer) => self.cancellation_tokens[peer].cancel(),
        }
        wait_until_idle().await;
    }

    /// Asserts that what the clients show matches `world`, and that the rules give the same result
    /// on both.
    async fn assert_matches(mut self, model: &TwoPeerModel, world: &World, path: &[Choice]) {
        let context = || format!("path {path:?}\nmodel: {}", describe(world));
        let mut observed = Observed::default();
        for peer in [A, B] {
            let model_peer = &world.peers[peer];

            let sends = std::mem::take(&mut self.sends[peer]);
            assert_eq!(sends.len(), model_peer.send_results.len(), "{}", context());
            let mut outcomes = Vec::new();
            for (id, (send, expected)) in
                sends.into_iter().zip(&model_peer.send_results).enumerate()
            {
                let result = if send.is_finished() {
                    Some(send.await.expect("the send task does not panic"))
                } else {
                    None
                };
                outcomes.push(match &result {
                    None => SendOutcome::Waiting,
                    Some(Ok(())) => SendOutcome::Succeeded,
                    Some(Err(_)) => SendOutcome::Failed,
                });
                assert_eq!(
                    result,
                    expected.map(client_result),
                    "peer {peer} send {id}\n{}",
                    context()
                );
            }

            let mut delivered = Vec::new();
            while let Ok(message) = self.subscriptions[peer].receiver.try_recv() {
                delivered.push(message.payload[0]);
            }
            assert_eq!(
                delivered,
                model_peer.delivered,
                "peer {peer} deliveries\n{}",
                context()
            );

            let other = endpoint(1 - peer);
            let provider = self.clients[peer]
                .inspect(move |core| core.crypto_provider(&other).cloned())
                .await
                .unwrap_or_else(|| NoiseCryptoProvider::new(FakeCrypto::new(peer as u8)));
            assert_eq!(
                provider,
                model_peer.provider,
                "peer {peer} crypto provider\n{}",
                context()
            );
            observed.outcomes[peer] = outcomes;
            observed.delivered[peer] = delivered;
            observed.keys[peer] = key(&provider);
        }
        let model_view = Observed {
            outcomes: [world.peers[A].outcomes(), world.peers[B].outcomes()],
            delivered: [
                world.peers[A].delivered.clone(),
                world.peers[B].delivered.clone(),
            ],
            keys: [world.peers[A].key(), world.peers[B].key()],
        };
        let sent = [world.sent(A), world.sent(B)];
        let settled = model.is_settled(world);
        assert_eq!(
            observed.rules(&sent, settled),
            model_view.rules(&sent, settled),
            "rules on the clients and on the model\n{}",
            context()
        );
        for peer in [A, B] {
            assert_eq!(
                self.network.in_flight(peer),
                world.in_flight_to[peer].len(),
                "frames in flight to peer {peer}\n{}",
                context()
            );
        }
    }
}

/// Applies `path` to the model and to two clients, then asserts that they agree.
pub(crate) async fn replay(model: &TwoPeerModel, path: &[Choice]) {
    let mut world = model.init_states().remove(0);
    let mut replay = Replay::start(path).await;
    for &choice in path {
        let mut possible = Vec::new();
        model.actions(&world, &mut possible);
        assert!(possible.contains(&choice), "{choice:?} is not possible");
        world = model.next_state(&world, choice).expect("next state");
        replay.apply(choice).await;
    }
    replay.assert_matches(model, &world, path).await;
}

/// The error that the client returns for a send that the crypto provider failed with `error`. The
/// replay network fails writes with [`ErrorKind::Other`].
fn client_result(result: Result<(), CryptoError>) -> Result<(), SendError> {
    result.map_err(|error| match error {
        CryptoError::WriteFailed => {
            SendError::Other(format!("write failed: {:?}", Some(ErrorKind::Other)))
        }
        error => SendError::Other(format!("{error:?}")),
    })
}

/// Returns once every task of the clients is idle. The tokio clock is paused, so it moves forward
/// only when no task can run.
async fn wait_until_idle() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

/// What the rules look at, for both peers.
#[derive(Default)]
struct Observed {
    outcomes: [Vec<SendOutcome>; 2],
    delivered: [Vec<u8>; 2],
    keys: [Option<HandshakeId>; 2],
}

impl Observed {
    /// Each rule of `tests/properties.rs` that applies to two peers, with its result. `sent` is
    /// what each peer's app sent; `settled` says whether nothing can change any more.
    fn rules(&self, sent: &[Vec<u8>; 2], settled: bool) -> Vec<(&'static str, bool)> {
        let once_settled = |holds: bool| !settled || holds;
        vec![
            (
                "delivered_in_send_order",
                [A, B]
                    .iter()
                    .all(|&peer| delivered_in_send_order(&sent[1 - peer], &self.delivered[peer])),
            ),
            (
                "succeeded_sends_are_delivered",
                once_settled([A, B].iter().all(|&peer| {
                    succeeded_sends_are_delivered(
                        &sent[peer],
                        &self.outcomes[peer],
                        &self.delivered[1 - peer],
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
                once_settled(self.outcomes.iter().all(|outcomes| no_send_waits(outcomes))),
            ),
        ]
    }
}

/// The id of the keys that `provider` holds, if it holds keys.
fn key(provider: &NoiseCryptoProvider<FakeCrypto>) -> Option<HandshakeId> {
    match &provider.state {
        NoiseSessionState::Responding { transport, .. }
        | NoiseSessionState::Established { transport } => Some(transport.handshake),
        NoiseSessionState::Idle | NoiseSessionState::Initiating { .. } => None,
    }
}
