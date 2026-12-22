//! Simulates users, a server with a central log, and auditors.
//!
//! ```text
//!  Client ---links---> +--------------------------+ --proposal--> Auditor 0..4
//!  Client <--log and-- | View 0    View 1 (fork)  | <-signature--
//!           proof      +--------------------------+
//! ```
//!
//! Clients run the real sync engine. A malicious server keeps several views, and chooses which one
//! a client or an auditor is shown.
//!
//! - [`honest`]: requests, storage and auditors fail at random, but nobody lies.
//! - [`attacks`]: the server lies, or auditors sign what they are asked to.
//! - [`large`]: a system with thousands of users.

#![allow(clippy::unwrap_used)]

#[path = "../common/mod.rs"]
mod common;
#[allow(dead_code)]
#[path = "../simulator/server.rs"]
mod server;
#[allow(dead_code)]
#[path = "../simulator/wire.rs"]
mod wire;

mod attacks;
mod client;
mod honest;
mod large;
mod messages;
mod network;
mod observations;
