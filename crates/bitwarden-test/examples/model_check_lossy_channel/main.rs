//! Checks a sender and a receiver on a channel that can drop frames. The example shows how to read
//! a rule that fails. Each part of the check is in its own file:
//!
//! - `production.rs`: the sender and the receiver. In a real crate, this file is production code.
//! - `spec.rs`: the projection and the rules. One rule fails, because the channel can drop a frame.
//! - `harness.rs`: the test setup. It has the model of the channel for the checker.
//! - `tests.rs`: the tests. They run the checker and read the shortest failing path from the
//!   report.
//!
//! Run with:
//! `cargo run --example model_check_lossy_channel -p bitwarden-test --features model-check`
//!
//! `cargo test -p bitwarden-test --features model-check` runs the tests in `tests.rs`.

#![allow(clippy::print_stdout)]

mod harness;
mod production;
mod spec;
mod tests;

fn main() {
    // The assertion in `check_channel` prints the report.
    let report = tests::check_channel();
    let path = tests::shortest_lost_message(&report);
    println!("A shortest path to a lost message:\n{path}");
}
