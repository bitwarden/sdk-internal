//! The infrastructure that the tests run on. No tests live here.
//!
//! - `model`: the `stateright` model of two clients over a network. It runs the real client cores
//!   and crypto providers, and owns only the environment: the network, the faults, the timers'
//!   firing, and the apps' scripts. It lists its properties, which call the rules of
//!   `properties.rs`.
//! - `checker`: runs the model checker and reports which properties fail.
//! - `fake_crypto`: Noise handshake crypto with key ids, so that states can be compared.
//! - `replay_network`, `replay`: a network that the test moves one step at a time, and the replay
//!   of model paths through real clients on it.
//! - `snow_peer`: one Noise provider with the real keys, for the tests with real keys.
//! - `stand_in_client`: runs the crate's existing client suites against the spike's client.

pub(crate) mod checker;
pub(crate) mod fake_crypto;
pub(crate) mod model;
pub(crate) mod replay;
pub(crate) mod replay_network;
pub(crate) mod snow_peer;
pub(crate) mod stand_in_client;
