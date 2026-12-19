//! Tests for the spike.
//!
//! - [`client_model`] and [`client_model_checks`]: a `stateright` model of two client cores, and
//!   the model checker runs over it.
//! - [`client_replay`]: client model paths replayed through two driver clients.
//! - [`existing_client_tests`]: the crate's client test suites, run against the client core.
//! - [`fake_crypto`]: crypto with key ids, so that states can be compared and hashed.
//! - [`model`]: a `stateright` model of two peers with the fake crypto, and the properties that
//!   must hold in every reachable state.
//! - [`model_checks`]: runs the model checker over the model with different faults switched on.
//! - [`scenarios`]: replays specific orders of events through the model.
//! - [`replay`] and [`replay_network`]: model paths replayed through two clients on a network that
//!   the test moves one step at a time.
//! - [`real_crypto`]: two sessions with the real crypto, and one against the existing
//!   `NoiseCryptoProvider`.
//! - [`peer_task`]: two peer tasks that talk over channels, with each session protocol.
//! - [`session_protocol`]: the two session protocols, driven directly through the trait.

mod client_model;
mod client_model_checks;
mod client_replay;
mod existing_client_tests;
mod fake_crypto;
mod model;
mod model_checks;
mod peer_task;
mod real_crypto;
mod replay;
mod replay_network;
mod scenarios;
mod session_protocol;
