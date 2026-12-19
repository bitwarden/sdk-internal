//! Spike: the IPC client as a core without I/O plus a thin async driver, with encryption behind a
//! per-peer crypto provider trait.
//!
//! Test-only for now. Production code does not use this module. The layout follows the crate:
//! - [`traits`]: the framework's traits.
//!   [`CryptoProvider`](traits::crypto_provider::CryptoProvider) is the point where an encryption
//!   scheme plugs in; the client holds one per peer.
//! - [`crypto_provider`]: its implementations, one folder each: `noise` (the Noise NN handshake and
//!   transport, as a synchronous state machine) and `no_encryption`.
//! - [`client`]: the client core without I/O, the driver that implements the crate's `IpcClient` on
//!   top of it, and a per-peer task.
//! - `tests`: the rules, the tests, and the harness they run on. `REPLAY.md` explains the replay.

pub(crate) mod client;
pub(crate) mod crypto_provider;
#[cfg(test)]
mod tests;
pub(crate) mod traits;
