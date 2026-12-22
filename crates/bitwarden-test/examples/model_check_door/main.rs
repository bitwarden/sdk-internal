//! Checks a door with a lock. Each part of the check is in its own file:
//!
//! - `production.rs`: the door. In a real crate, this file is production code.
//! - `spec.rs`: the projection and the rules. The rules say what must be true and what must be
//!   reachable.
//! - `harness.rs`: the test setup. It has the model for the checker and the real door for replay.
//! - `tests.rs`: the tests. They run the checker and replay the paths of the model.
//!
//! Run with:
//! `cargo run --example model_check_door -p bitwarden-test --features model-check`
//!
//! `cargo test -p bitwarden-test --features model-check` runs the tests in `tests.rs`.

#![allow(clippy::print_stdout)]

mod harness;
mod production;
mod spec;
mod tests;

fn main() {
    // The assertion in `check_door` prints the report.
    tests::check_door();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        // A paused clock skips the sleeps of the real door.
        .start_paused(true)
        .build()
        .expect("the runtime starts");
    runtime.block_on(tests::replay_door());
    println!("The real door follows every path of up to 6 steps.");
}
