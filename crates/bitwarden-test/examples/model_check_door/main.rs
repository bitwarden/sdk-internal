//! Checks a door with a lock. Each part of the check is in its own file:
//!
//! - `production.rs`: the door. In a real crate, this file is production code.
//! - `rules.rs`: the rules. The rules say what must be true and what must be reachable. They read
//!   the state of the door.
//! - `world.rs`: the world that the checker explores. It has the door and no other parts.
//! - `tests.rs`: the test. It runs the checker.
//!
//! Run with:
//! `cargo run --example model_check_door -p bitwarden-test --features model-check`
//!
//! `cargo test -p bitwarden-test --features model-check` runs the tests in `tests.rs`.

mod production;
mod rules;
mod tests;
mod world;

fn main() {
    // The assertion in `check_door` prints the report.
    tests::check_door();
}
