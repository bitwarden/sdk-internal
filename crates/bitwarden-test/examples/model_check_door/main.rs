//! Checks a door with a lock, and replays the paths of the check against a real door. Each part
//! is in its own file:
//!
//! - `production.rs`: the door, a plain state machine. In a real crate, this file is production
//!   code.
//! - `driver.rs`: the motor door, the real door around the state machine. Each move takes a second.
//!   In a real crate, this file is production code too.
//! - `rules.rs`: the rules. The rules say what must be true and what must be reachable. They read
//!   the state of the door.
//! - `world.rs`: the world that the checker explores. It has the door and no other parts.
//! - `replay.rs`: the real counterpart of the world, for replay. It drives the motor door.
//! - `tests.rs`: the tests. They run the checker and the replay.
//!
//! Run with:
//! `cargo run --example model_check_door -p bitwarden-test --features model-check`
//!
//! `cargo test -p bitwarden-test --features model-check` runs the tests in `tests.rs`.

mod driver;
mod production;
mod replay;
mod rules;
mod tests;
mod world;

fn main() {
    // The assertion in `check_door` prints the report.
    tests::check_door();

    // A paused clock skips the time that the motor takes.
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("the runtime starts")
        .block_on(tests::replay_door());
}
