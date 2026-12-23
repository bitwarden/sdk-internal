//! Checks a door with a lock, and replays the paths of the check against a real door. The
//! model-check README explains the layout of an example.
//!
//! - `door.rs`: the door, a plain state machine. Production code.
//! - `motor_door.rs`: the motor door, the real door around the state machine. Production code.
//! - `tests/rules.rs`: the rules of the door.
//! - `tests/world.rs`: the world that the checker explores.
//! - `tests/replay.rs`: the real system behind the world, for replay.
//! - `tests/mod.rs`: the tests, and the functions that `main` calls.
//!
//! Run with:
//! `cargo run --example model_check_door -p bitwarden-test --features model-check`

mod door;
mod motor_door;
mod tests;

fn main() {
    // The assertions in `check_door` and `check_door_with_off_by_one` print the reports.
    tests::check_door();
    tests::check_door_with_off_by_one();

    // A paused clock skips the time that the motor takes.
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("the runtime starts")
        .block_on(tests::replay_door());
}
