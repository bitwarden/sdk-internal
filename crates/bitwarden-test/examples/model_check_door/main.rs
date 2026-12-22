//! Checks a door with a lock, and replays the paths of the check against a real door.
//!
//! The production code is at the top of the example. In a real crate, these files are production
//! code:
//!
//! - `door.rs`: the door, a plain state machine.
//! - `motor_door.rs`: the motor door, the real door around the state machine. Each move takes a
//!   second.
//!
//! Everything that exists only for the check is in `tests/`:
//!
//! - `rules.rs`: the rules. The rules say what must be true and what must be reachable. They read
//!   the state of the door.
//! - `world.rs`: the world that the checker explores. It has the door and no other parts.
//! - `replay.rs`: the real counterpart of the world, for replay. It drives the motor door.
//! - `checks.rs`: the `#[test]` functions, and the functions that `main` calls. They run the
//!   checker and the replay.
//!
//! Run with:
//! `cargo run --example model_check_door -p bitwarden-test --features model-check`
//!
//! `cargo test -p bitwarden-test --features model-check` runs the tests in `tests/checks.rs`.

mod door;
mod motor_door;
mod tests;

use tests::checks;

fn main() {
    // The assertion in `check_door` prints the report.
    checks::check_door();

    // A paused clock skips the time that the motor takes.
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("the runtime starts")
        .block_on(checks::replay_door());
}
