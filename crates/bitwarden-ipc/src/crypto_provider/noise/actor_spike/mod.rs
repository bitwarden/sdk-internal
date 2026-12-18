//! Spike: the per-peer Noise session as a pure step function, checked with `stateright`.
//!
//! Test-only. Production code does not use this module.
//!
//! - [`step`]: `step(state, event) -> effects`, no locks, channels, or async.
//! - [`crypto`]: the crypto behind a trait, with the real snow-based implementation and an abstract
//!   one for the checker.
//! - [`model`]: two peers, FIFO networks, timers, write faults, loss; invariants ported from the
//!   Quint model.

mod crypto;
mod model;
mod scenarios;
mod shell;
mod step;
