//! Checks two endpoints that send messages over a network that can lose frames. An endpoint sends
//! a message again until it gets an acknowledgement. The example shows how to read a rule that
//! fails. Each part of the check is in its own file:
//!
//! - `production.rs`: the endpoint, and a second version that gives each message to the app only
//!   once. In a real crate, this file is production code.
//! - `rules.rs`: the projection and the rules. One rule fails for the first version, because an
//!   endpoint can send a message twice.
//! - `network.rs`, `timers.rs`, `script.rs`: the environment parts. Each part has its own state and
//!   choices, and takes the actions of the endpoints that it cares about.
//! - `world.rs`: the world that the checker explores. It joins the endpoints and the environment
//!   parts.
//! - `tests.rs`: the tests. They run the checker on both versions, and read the shortest failing
//!   path from the report.
//!
//! Run with:
//! `cargo run --example model_check_retrying_sender -p bitwarden-test --features model-check`
//!
//! `cargo test -p bitwarden-test --features model-check` runs the tests in `tests.rs`.

#![allow(clippy::print_stdout)]

mod network;
mod production;
mod rules;
mod script;
mod tests;
mod timers;
mod world;

fn main() {
    // The assertion in `check_endpoints` prints the report.
    let report = tests::check_endpoints();
    let path = tests::shortest_double_delivery(&report);
    println!("A shortest path to a message that reaches the app twice:\n{path}");

    tests::check_dedup_endpoints();
}
