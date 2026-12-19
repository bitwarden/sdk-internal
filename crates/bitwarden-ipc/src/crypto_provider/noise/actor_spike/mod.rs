//! Spike: the IPC client as a core without I/O plus a thin async driver, with the Noise session as
//! a synchronous state machine behind a session protocol trait.
//!
//! Test-only for now. Production code does not use this module.
//!
//! Candidates for production code:
//! - [`client_core`]: the client without I/O. One state value takes one event at a time and returns
//!   the actions to perform.
//! - [`client_driver`]: the crate's `IpcClient` on top of the core. It owns the backend, the tasks,
//!   and the timers.
//! - [`session_protocol`]: the trait through which the per-peer task drives a session. It is the
//!   point where an encryption scheme plugs in.
//! - [`plaintext_session`]: a session without encryption.
//! - [`session`]: [`PeerSession`](session::PeerSession), the state machine. It takes one event at a
//!   time and returns the actions to perform. It has no locks, channels, or async code. With the
//!   real crypto, it implements the session protocol.
//! - [`noise_crypto`]: the crypto that the session uses, behind a trait, with the real snow-based
//!   implementation.
//! - [`peer_task`]: a task that owns one peer's session and does its I/O, without the rest of the
//!   client.
//!
//! Test-only code is in `tests/`: fake crypto with key ids, a `stateright` model of two peers that
//! the model checker explores in every order of events, replays of specific orders, and tests with
//! the real crypto and the existing `NoiseCryptoProvider`, the crate's client suites run against
//! the driver, and model paths replayed through two drivers. `REPLAY.md` explains the replay.

mod client_core;
mod client_driver;
mod noise_crypto;
mod peer_task;
mod plaintext_session;
mod session;
mod session_protocol;
#[cfg(test)]
mod tests;
