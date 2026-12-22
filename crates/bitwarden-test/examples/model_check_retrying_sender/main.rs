//! Checks two peers that send messages over a network that can lose frames. A peer sends
//! a message again until it gets an acknowledgement. The example shows how to read a rule that
//! fails. Each part of the check is in its own file:
//!
//! - `production.rs`: the peer, and a second version that gives each message to the app only once.
//!   In a real crate, this file is production code.
//! - `driver.rs`: the async layer around a peer. Each peer runs in a task that takes events from a
//!   channel, calls the step function, and performs the actions. In a real crate, this file is
//!   production code too.
//! - `rules.rs`: the projection and the rules. One rule fails for the first version, because an
//!   peer can send a message twice.
//! - `network.rs`, `timers.rs`, `script.rs`: the environment parts. Each part has its own state and
//!   choices, and takes the actions of the peers that it cares about.
//! - `world.rs`: the world that the checker explores. It joins the peers and the environment parts.
//! - `test_network.rs`, `test_timers.rs`: the test doubles of the network and the timers. Replay
//!   uses them to make each choice of the network and the timers happen in the real system.
//! - `replay.rs`: the real counterpart of the worlds, for replay. It starts the drivers with the
//!   test doubles, and gives each environment part of the world its real counterpart.
//! - `tests.rs`: the tests. They run the checker on both versions, read the shortest failing path
//!   from the report, and replay paths of the worlds against the drivers.
//!
//! Run with:
//! `cargo run --example model_check_retrying_sender -p bitwarden-test --features model-check`
//!
//! `cargo test -p bitwarden-test --features model-check` runs the tests in `tests.rs`.

#![allow(clippy::print_stdout)]

mod driver;
mod network;
mod production;
mod replay;
mod rules;
mod script;
mod test_network;
mod test_timers;
mod tests;
mod timers;
mod world;

fn main() {
    // The assertion in `check_peers` prints the report.
    let report = tests::check_peers(world::two_peers());
    let path = tests::shortest_double_delivery(&report);
    println!("A shortest path to a message that reaches the app twice:\n{path}");

    tests::check_deduplicating_peers();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("the runtime starts");
    runtime
        .block_on(tests::replay_peers())
        .expect("the real peers follow the world");
    runtime
        .block_on(tests::replay_deduplicating_peers())
        .expect("the real deduplicating peers follow the world");
    let mismatch = runtime.block_on(tests::replay_with_planted_bug());
    println!("Replay against a driver with a planted bug fails:\n{mismatch}");
}
