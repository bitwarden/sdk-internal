//! Model paths replayed through two [`CoreIpcClient`]s over a [`ReplayNetwork`].
//!
//! A path is a list of [`Choice`]s of [`TwoPeerModel`]. The replay applies each choice to the
//! model and does the same thing to the clients: an app send becomes `IpcClient::send`, a frame
//! that a peer receives is handed over by the network, a timer is fired on demand. At the end, it
//! asserts that what the clients show matches the model's world:
//! - the result of every send, or that it still waits;
//! - the payloads each client's subscription got, in order;
//! - each client's session with the other client, compared field by field.
//!
//! The clients run the Noise session with the fake crypto, so that their keys and tie-breaks are
//! the model's. The client writes to the backend as soon as the session asks, so a replayable path
//! completes a peer's writes right after the choice that caused them. The network takes the
//! outcome of each write from a script built from the path.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use bitwarden_threading::cancellation_token::CancellationToken;
use stateright::Model;
use tokio::task::JoinHandle;

use super::{
    super::{
        client_driver::CoreIpcClient,
        session::PeerSession,
        session_protocol::{SendError as SessionError, SendId},
    },
    fake_crypto::FakeCrypto,
    model::{
        A, B,
        Choice::{self, *},
        TwoPeerModel, World, describe, payload,
    },
    replay_network::{ReplayBackend, ReplayNetwork, WriteOutcome, endpoint},
};
use crate::{
    IpcClient, IpcClientSubscription,
    error::{ErrorKind, SendError},
    message::OutgoingMessage,
};

type Client = CoreIpcClient<ReplayBackend, PeerSession<FakeCrypto>>;

const WITH_TIMERS: TwoPeerModel = TwoPeerModel {
    sends_per_peer: 2,
    timers: true,
    write_failures: false,
    writes_fail_after_sending: false,
    lossy_network: false,
    stops: false,
};

/// Every option on: timers, failed writes, writes that fail after sending, a lossy network, and
/// stops.
const EVERYTHING: TwoPeerModel = TwoPeerModel {
    sends_per_peer: 2,
    timers: true,
    write_failures: true,
    writes_fail_after_sending: true,
    lossy_network: true,
    stops: true,
};

#[tokio::test(start_paused = true)]
async fn round_trip_matches_the_model() {
    replay(
        &WITH_TIMERS,
        &[
            AppSends(A),      // A starts a handshake
            WriteSucceeds(A), // Start(h0) on its way to B
            Receives(B),      // B answers
            WriteSucceeds(B), // Finish(h0) on its way to A; B is Established
            Receives(A),      // A is Established and writes payload 1
            WriteSucceeds(A), // A's send returns Ok
            Receives(B),      // B delivers 1
            AppSends(B),      // B writes payload 11 at once
            WriteSucceeds(B), // B's send returns Ok
            Receives(A),      // A delivers 11
        ],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn simultaneous_handshakes_match_the_model() {
    replay(
        &WITH_TIMERS,
        &[
            AppSends(A),      // A: Initiating(h0)
            WriteSucceeds(A), //
            AppSends(B),      // B: Initiating(h1)
            WriteSucceeds(B), //
            Receives(A),      // A keeps its own handshake
            Receives(B),      // B answers A's handshake
            WriteSucceeds(B), // Finish(h0) out; B: Established, writes 11
            WriteSucceeds(B), // 11 out; B's send returns Ok
            Receives(A),      // A: Established(h0), writes 1
            WriteSucceeds(A), // 1 out; A's send returns Ok
            Receives(A),      // A delivers 11
            Receives(B),      // B delivers 1
        ],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn failed_handshake_write_matches_the_model() {
    replay(
        &TwoPeerModel {
            write_failures: true,
            ..WITH_TIMERS
        },
        &[
            AppSends(A),      // A starts a handshake
            WriteFails(A),    // the Start never goes out: A's send fails, A is Idle
            AppSends(A),      // A starts a new handshake for its second send
            WriteSucceeds(A), //
            Receives(B),      //
            WriteSucceeds(B), // B: Established
            Receives(A),      // A: Established, writes payload 2
            WriteSucceeds(A), //
            Receives(B),      // B delivers 2
        ],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn lost_handshake_start_matches_the_model() {
    replay(
        &TwoPeerModel {
            lossy_network: true,
            ..WITH_TIMERS
        },
        &[
            AppSends(A),      //
            WriteSucceeds(A), //
            NetworkLoses(B),  // the Start is lost
            TimerFires(A),    // A's first send times out
            AppSends(A),      // the second send waits for the same handshake
            TimerFires(A),    // and times out too
        ],
    )
    .await;
}

/// Every replayable path of the model with all options on, up to this many choices.
const ENUMERATED_DEPTH: usize = 8;

#[tokio::test(start_paused = true)]
async fn every_short_path_matches_the_model() {
    let paths = replayable_paths(&EVERYTHING, ENUMERATED_DEPTH);
    let start = Instant::now();
    for path in &paths {
        replay(&EVERYTHING, path).await;
    }
    println!(
        "replayed {} paths of up to {ENUMERATED_DEPTH} choices in {:?}",
        paths.len(),
        start.elapsed()
    );
    assert!(paths.len() > 1000, "only {} paths", paths.len());
}

/// Every path from the initial world with `depth` choices (more if writes are still pending
/// then, fewer if nothing more can happen), in which each peer's writes complete right after the
/// choice that caused them.
fn replayable_paths(model: &TwoPeerModel, depth: usize) -> Vec<Vec<Choice>> {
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
            Client::with_manual_timers(network.backend(A), || PeerSession::new(FakeCrypto::new(0))),
            Client::with_manual_timers(network.backend(B), || PeerSession::new(FakeCrypto::new(1))),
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

    /// Asserts that what the clients show matches `world`.
    async fn assert_matches(mut self, world: &World, path: &[Choice]) {
        let context = || format!("path {path:?}\nmodel: {}", describe(world));
        for peer in [A, B] {
            let model_peer = &world.peers[peer];

            let sends = std::mem::take(&mut self.sends[peer]);
            assert_eq!(sends.len(), model_peer.send_results.len(), "{}", context());
            for (id, (send, expected)) in
                sends.into_iter().zip(&model_peer.send_results).enumerate()
            {
                match expected {
                    None => assert!(
                        !send.is_finished(),
                        "peer {peer} send {id} should wait\n{}",
                        context()
                    ),
                    Some(expected) => {
                        assert!(
                            send.is_finished(),
                            "peer {peer} send {id} should be done\n{}",
                            context()
                        );
                        let result = send.await.expect("the send task does not panic");
                        assert_eq!(
                            result,
                            client_result(*expected),
                            "peer {peer} send {id}\n{}",
                            context()
                        );
                    }
                }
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
            let session = self.clients[peer]
                .inspect(move |core| core.session(&other).cloned())
                .await
                .unwrap_or_else(|| PeerSession::new(FakeCrypto::new(peer as u8)));
            assert_eq!(
                session,
                model_peer.session,
                "peer {peer} session\n{}",
                context()
            );
        }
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
async fn replay(model: &TwoPeerModel, path: &[Choice]) {
    let mut world = model.init_states().remove(0);
    let mut replay = Replay::start(path).await;
    for &choice in path {
        let mut possible = Vec::new();
        model.actions(&world, &mut possible);
        assert!(possible.contains(&choice), "{choice:?} is not possible");
        world = model.next_state(&world, choice).expect("next state");
        replay.apply(choice).await;
    }
    replay.assert_matches(&world, path).await;
}

/// The error that the client returns for a send that the session failed with `error`. The replay
/// network fails writes with [`ErrorKind::Other`].
fn client_result(result: Result<(), SessionError>) -> Result<(), SendError> {
    result.map_err(|error| match error {
        SessionError::WriteFailed => {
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
