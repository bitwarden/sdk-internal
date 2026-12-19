//! Model paths replayed through two real clients over a network that the test moves one step at
//! a time. See `REPLAY.md` for how a path becomes a test.

use std::time::Instant;

use super::harness::{
    client_model::{ApiCall, ClientModel, SMALL_PAYLOAD_LIMIT, SmallNoEncryptionCryptoProvider},
    client_replay,
    session_model::{A, B, Choice::*, TwoPeerModel},
    session_replay::{replay, replayable_paths},
};

// Two peers, each with a Noise crypto provider with fake keys.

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

// Two clients, each with its client core.

/// A fragmented send, an RPC request, a broadcast, a stop and a start on one client, and a send
/// on the other, with lost frames and failed writes.
fn client_model() -> ClientModel<SmallNoEncryptionCryptoProvider> {
    let send = |payload| ApiCall::Send {
        payload,
        topic: Some("topic".to_owned()),
    };
    ClientModel {
        new_provider: [
            SmallNoEncryptionCryptoProvider::default,
            SmallNoEncryptionCryptoProvider::default,
        ],
        scripts: [
            vec![
                send(vec![2; SMALL_PAYLOAD_LIMIT + 1]),
                ApiCall::Request { id: 0 },
                ApiCall::Broadcast { payload: vec![4] },
                ApiCall::Stop,
                ApiCall::Start,
            ],
            vec![send(vec![3])],
        ],
        write_failures: true,
        lossy_network: true,
        crypto_timers: false,
    }
}

/// Every replayable path of [`client_model`] up to this many choices.
const CLIENT_DEPTH: usize = 10;

#[tokio::test(start_paused = true)]
async fn every_short_client_path_matches_the_model() {
    let model = client_model();
    let paths = client_replay::replayable_paths(&model, CLIENT_DEPTH);
    let start = Instant::now();
    for path in &paths {
        client_replay::replay(&model, path).await;
    }
    println!(
        "replayed {} client paths of up to {CLIENT_DEPTH} choices in {:?}",
        paths.len(),
        start.elapsed()
    );
    assert!(paths.len() > 1000, "only {} paths", paths.len());
}
