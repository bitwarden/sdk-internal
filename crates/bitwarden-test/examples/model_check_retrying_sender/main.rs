//! Checks two peers that send messages over a network that can lose frames, and replays the paths
//! of the check against async drivers. The model-check README explains the layout of an example.
//!
//! - `peer.rs`: the peer, and a second version that gives each message to the app only once.
//!   Production code.
//! - `peer_driver.rs`: the async layer around a peer. Production code.
//! - `tests/rules.rs`: the projection and the rules of the peers.
//! - `tests/world/mod.rs`: the worlds that the checker explores. The other files in `tests/world/`
//!   are the environment parts: the network, the timers, and the app.
//! - `tests/replay/mod.rs`: the real system behind the worlds, for replay. The other files in
//!   `tests/replay/` are the test doubles of the network and the timers.
//! - `tests/mod.rs`: the tests, and the functions that `main` calls.
//!
//! Run with:
//! `cargo run --example model_check_retrying_sender -p bitwarden-test --features model-check`

#![allow(clippy::print_stdout)]

mod peer;
mod peer_driver;
mod tests;

fn main() {
    // The assertion in `check_peers` prints the report.
    let report = tests::check_peers(tests::world::two_peers());
    let path = tests::shortest_double_delivery(&report);
    println!("A shortest path to a message that reaches the app twice:\n{path}");

    tests::check_deduplicating_peers();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("the runtime starts");
    runtime.block_on(tests::replay_peers());
    runtime.block_on(tests::replay_deduplicating_peers());
    let report = runtime.block_on(tests::replay_with_planted_fault());
    println!("Replay against a test network with a planted fault:\n{report}");
}
