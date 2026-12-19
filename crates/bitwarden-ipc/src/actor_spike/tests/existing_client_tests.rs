//! The crate's client test suites, run against the spike's client.
//!
//! `behavior_tests.rs` and `broadcast_tests.rs` take their client type from `super`. Here, that is
//! the stand-in `IpcClientImpl`, which runs on the spike's client core.

#[allow(unused_imports, reason = "the included suites use it through `super`")]
use super::harness::stand_in_client::IpcClientImpl;

#[allow(
    clippy::duplicate_mod,
    reason = "the suite runs a second time, against the client core"
)]
#[path = "../../behavior_tests.rs"]
mod behavior_tests;
#[allow(
    clippy::duplicate_mod,
    reason = "the suite runs a second time, against the client core"
)]
#[path = "../../broadcast_tests.rs"]
mod broadcast_tests;
