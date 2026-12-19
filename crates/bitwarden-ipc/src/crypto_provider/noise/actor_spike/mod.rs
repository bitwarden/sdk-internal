//! Spike: one peer's Noise session as a synchronous state machine, driven by one task per peer.
//!
//! Test-only for now. Production code does not use this module.
//!
//! Candidates for production code:
//! - [`session_protocol`]: the trait through which the per-peer task drives a session. It is the
//!   point where an encryption scheme plugs in.
//! - [`plaintext_session`]: a session without encryption.
//! - [`session`]: [`PeerSession`](session::PeerSession), the state machine. It takes one event at a
//!   time and returns the actions to perform. It has no locks, channels, or async code. With the
//!   real crypto, it implements the session protocol.
//! - [`noise_crypto`]: the crypto that the session uses, behind a trait, with the real snow-based
//!   implementation.
//! - [`peer_task`]: the task that owns one peer's session and does its I/O.
//!
//! Test-only code is in `tests/`: fake crypto with key ids, a `stateright` model of two peers that
//! the model checker explores in every order of events, replays of specific orders, and tests with
//! the real crypto and the existing `NoiseCryptoProvider`.

mod noise_crypto;
mod peer_task;
mod plaintext_session;
mod session;
mod session_protocol;
#[cfg(test)]
mod tests;
