//! Simulates actors appending to and reading trust logs through an untrusted server.
//!
//! ```text
//!  Device A --append--> +--------+ --serve--> Reader (full / sparse, each entitlement)
//!  Device B --append--> | Server |                      |
//!     ^                 +--------+                      v
//!     +------ sync ---------+                 compared with Model
//! ```
//!
//! The honest scenarios run random histories and compare every reader with the [`model`]. The
//! attack scenarios tamper with what the server serves. The [`limits`] scenarios succeed for the
//! attacker, and document what the protocol does not prevent.
//!
//! The [`session`] scenarios replay recorded events. The [`sync`] scenarios run several devices
//! against one server, and fail or lie at every step. The [`sync::hostile`] and
//! [`sync::byzantine`] scenarios run them against a malicious server.

#![allow(clippy::unwrap_used)]

#[path = "../common/mod.rs"]
mod common;

mod anchor;
mod attacks;
mod honest;
mod limits;
mod malformed;
mod model;
mod replay_log;
mod server;
mod session;
mod sync;
mod transfer;
mod wire;
mod world;
