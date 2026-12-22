//! Checks two peers that send messages over a network that can lose frames. A peer sends a
//! message again until it gets an acknowledgement. The example shows how to read a rule that
//! fails, and replays the paths of the check against async drivers.
//!
//! The production code is at the top of the example. In a real crate, these files are production
//! code:
//!
//! - `peer.rs`: the peer, and a second version that gives each message to the app only once.
//! - `peer_driver.rs`: the async layer around a peer. Each peer runs in a task that takes events
//!   from a channel, calls the step function, and performs the actions.
//!
//! Everything that exists only for the check is in `tests/`:
//!
//! - `rules.rs`: the projection and the rules. One rule fails for the first version, because a peer
//!   can send a message twice.
//! - `network.rs`, `timers.rs`, `script.rs`: the environment parts. Each part has its own state and
//!   choices, and takes the actions of the peers that it cares about.
//! - `world.rs`: the worlds that the checker explores. They join the peers and the environment
//!   parts.
//! - `test_network.rs`, `test_timers.rs`: the test doubles of the network and the timers. Replay
//!   uses them to make each choice of the network and the timers happen in the real system.
//! - `replay.rs`: the real counterpart of the worlds, for replay. It starts the drivers with the
//!   test doubles, and gives each environment part of the world its real counterpart.
//! - `checks.rs`: the `#[test]` functions, and the functions that `main` calls. They run the
//!   checker on both versions, read the shortest failing path from the report, and replay paths of
//!   the worlds against the drivers.
//!
//! Run with:
//! `cargo run --example model_check_retrying_sender -p bitwarden-test --features model-check`
//!
//! `cargo test -p bitwarden-test --features model-check` runs the tests in `tests/checks.rs`.

#![allow(clippy::print_stdout)]

mod peer;
mod peer_driver;
mod tests;

use tests::checks;

fn main() {
    // The assertion in `check_peers` prints the report.
    let report = checks::check_peers(tests::world::two_peers());
    let path = checks::shortest_double_delivery(&report);
    println!("A shortest path to a message that reaches the app twice:\n{path}");

    checks::check_deduplicating_peers();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("the runtime starts");
    runtime
        .block_on(checks::replay_peers())
        .expect("the real peers follow the world");
    runtime
        .block_on(checks::replay_deduplicating_peers())
        .expect("the real deduplicating peers follow the world");
    let mismatch = runtime.block_on(checks::replay_with_planted_bug());
    println!("Replay against a driver with a planted bug fails:\n{mismatch}");
}
