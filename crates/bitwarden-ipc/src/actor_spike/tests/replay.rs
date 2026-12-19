//! Model paths replayed through two real clients over a network that the test moves one step at
//! a time. `harness/replay.rs` maps each model choice to what it does to the clients; see
//! `REPLAY.md` for how a path becomes a test.

use std::time::Instant;

use super::harness::{
    fake_crypto::FakeCrypto,
    model::{
        A, ApiCall, B,
        Choice::{self, *},
        ClientModel, ModelProtocol, SMALL_PAYLOAD_LIMIT, byte_sends,
    },
    replay::{replay, replayable_paths},
};
use crate::actor_spike::crypto_provider::noise::NoiseCryptoProvider;

// Sessions only: two clients with Noise providers with fake keys, and only one-byte sends.

/// Two one-byte sends per client, and handshake timers.
fn noise_sends() -> ClientModel<NoiseCryptoProvider<FakeCrypto>> {
    ClientModel::noise([byte_sends(A, 2), byte_sends(B, 2)])
}

#[tokio::test(start_paused = true)]
async fn round_trip_matches_the_model() {
    replay(
        &noise_sends(),
        &[
            ApiCall(A),        // A starts a handshake
            WriteCompletes(A), // Start(h0) on its way to B
            Receives(B),       // B answers
            WriteCompletes(B), // Finish(h0) on its way to A; B is Established
            Receives(A),       // A is Established and writes payload 1
            WriteCompletes(A), // A's send returns Ok
            Receives(B),       // B delivers 1
            ApiCall(B),        // B writes payload 11 at once
            WriteCompletes(B), // B's send returns Ok
            Receives(A),       // A delivers 11
        ],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn simultaneous_handshakes_match_the_model() {
    replay(
        &noise_sends(),
        &[
            ApiCall(A),        // A: Initiating(h0)
            WriteCompletes(A), //
            ApiCall(B),        // B: Initiating(h1)
            WriteCompletes(B), //
            Receives(A),       // A keeps its own handshake
            Receives(B),       // B answers A's handshake
            WriteCompletes(B), // Finish(h0) out; B: Established, writes 11
            WriteCompletes(B), // 11 out; B's send returns Ok
            Receives(A),       // A: Established(h0), writes 1
            WriteCompletes(A), // 1 out; A's send returns Ok
            Receives(A),       // A delivers 11
            Receives(B),       // B delivers 1
        ],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn failed_handshake_write_matches_the_model() {
    replay(
        &ClientModel {
            write_failures: true,
            ..noise_sends()
        },
        &[
            ApiCall(A),        // A starts a handshake
            WriteFails(A),     // the Start never goes out: A's send fails, A is Idle
            ApiCall(A),        // A starts a new handshake for its second send
            WriteCompletes(A), //
            Receives(B),       //
            WriteCompletes(B), // B: Established
            Receives(A),       // A: Established, writes payload 2
            WriteCompletes(A), //
            Receives(B),       // B delivers 2
        ],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn lost_handshake_start_matches_the_model() {
    replay(
        &ClientModel {
            lossy_network: true,
            ..noise_sends()
        },
        &[
            ApiCall(A),             //
            WriteCompletes(A),      //
            NetworkLoses(B),        // the Start is lost
            CryptoTimerFires(A, 0), // A's first send times out
            ApiCall(A),             // the second send waits for the same handshake
            CryptoTimerFires(A, 0), // and times out too
        ],
    )
    .await;
}

/// Replays every replayable path of `model` up to `depth` choices, and returns how many.
async fn replay_every_path<Crypto: ModelProtocol>(
    model: &ClientModel<Crypto>,
    depth: usize,
) -> usize {
    let paths: Vec<Vec<Choice>> = replayable_paths(model, depth);
    let start = Instant::now();
    for path in &paths {
        replay(model, path).await;
    }
    println!(
        "replayed {} paths of up to {depth} choices in {:?}",
        paths.len(),
        start.elapsed()
    );
    paths.len()
}

/// Every option on: timers, failed writes, writes that fail after sending, a lossy network, and
/// halts.
#[tokio::test(start_paused = true)]
async fn every_short_session_path_matches_the_model() {
    let model = ClientModel {
        write_failures: true,
        writes_fail_after_sending: true,
        lossy_network: true,
        halts: true,
        ..noise_sends()
    };
    assert!(replay_every_path(&model, 8).await > 1000);
}

/// A fragmented send, an RPC request, a broadcast, a stop and a start on one client, and a send
/// on the other, with lost frames and failed writes.
#[tokio::test(start_paused = true)]
async fn every_short_path_with_every_call_matches_the_model() {
    let send = |payload| ApiCall::Send {
        payload,
        topic: Some("topic".to_owned()),
    };
    let model = ClientModel {
        write_failures: true,
        lossy_network: true,
        ..ClientModel::no_encryption([
            vec![
                send(vec![2; SMALL_PAYLOAD_LIMIT + 1]),
                ApiCall::Request { id: 0 },
                ApiCall::Broadcast { payload: vec![4] },
                ApiCall::Stop,
                ApiCall::Start,
            ],
            vec![send(vec![3])],
        ])
    };
    assert!(replay_every_path(&model, 10).await > 1000);
}
