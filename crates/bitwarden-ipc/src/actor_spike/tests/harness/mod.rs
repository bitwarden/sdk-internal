//! The infrastructure that the tests run on. No tests live here.
//!
//! - `session_model`, `client_model`: the `stateright` models of two peers and of two clients:
//!   their state, their choices, and the transitions. Each lists its properties, which call the
//!   rules of `properties.rs`.
//! - `checker`: runs the model checker and reports which properties fail.
//! - `fake_crypto`: Noise handshake crypto with key ids, so that states can be compared.
//! - `replay_network`, `session_replay`, `client_replay`: a network that the test moves one step at
//!   a time, and the replay of model paths through real clients on it.
//! - `snow_peer`, `peer_tasks`, `stand_in_client`: helpers for the tests with real keys, the
//!   per-peer tasks, and the crate's existing client suites.

pub(crate) mod checker;
pub(crate) mod client_model;
pub(crate) mod client_replay;
pub(crate) mod fake_crypto;
pub(crate) mod peer_tasks;
pub(crate) mod replay_network;
pub(crate) mod session_model;
pub(crate) mod session_replay;
pub(crate) mod snow_peer;
pub(crate) mod stand_in_client;
