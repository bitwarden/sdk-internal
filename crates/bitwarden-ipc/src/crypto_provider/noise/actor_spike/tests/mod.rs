//! Tests for the spike.
//!
//! - [`fake_crypto`]: crypto with key ids, so that states can be compared and hashed.
//! - [`model`]: a `stateright` model of two peers with the fake crypto, and the properties that
//!   must hold in every reachable state.
//! - [`model_checks`]: runs the model checker over the model with different faults switched on.
//! - [`scenarios`]: replays specific orders of events through the model.
//! - [`real_crypto`]: two sessions with the real crypto, and one against the existing
//!   `NoiseCryptoProvider`.
//! - [`peer_task`]: two peer tasks that talk over channels, with each session protocol.
//! - [`session_protocol`]: the two session protocols, driven directly through the trait.

mod fake_crypto;
mod model;
mod model_checks;
mod peer_task;
mod real_crypto;
mod scenarios;
mod session_protocol;
