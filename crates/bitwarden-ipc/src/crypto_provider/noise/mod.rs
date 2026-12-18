//! # Noise Crypto Provider
//!
//! Implements IPC encryption using the [Noise Protocol Framework](http://noiseprotocol.org/)
//! with the NN handshake pattern. Either side may lose state due to process reload, so
//! re-handshakes are expected. Security is provided against passive attackers of both
//! traffic and to some extent to subsequent key compromise, but active MITM attacks
//! are not protected against.
//!
//! ## Protocol Flow
//!
//! ```text
//! Initiator                              Responder
//!     |                                      |
//!     |--- HandshakeStart ------------------>|
//!     |<-- HandshakeFinish ------------------|
//!     |                                      |
//!     |     [Both derive transport keys]     |
//!     |                                      |
//!     |--- TransportFrame (encrypted) ------>|
//!     |<-- TransportFrame (encrypted) -------|
//!     |              ...                     |
//!     |                                      |
//!     | [If responder has no session for an  |
//!     |  incoming TransportFrame, it replies |
//!     |  with CryptoInvalidated so both      |
//!     |  sides reset and re-handshake]       |
//!     |                                      |
//!     |--- TransportFrame (no session) ----->|
//!     |<-- CryptoInvalidated ----------------|
//!     |--- HandshakeStart ------------------>|
//!     |<-- HandshakeFinish ------------------|
//!     |              ...                     |
//!     |                                      |
//!     | [A TransportFrame that fails to      |
//!     |  decrypt, or a HandshakeStart while  |
//!     |  a side's own handshake is pending,  |
//!     |  makes that side drop its session    |
//!     |  and reply with CryptoInvalidated]   |
//!     |                                      |
//!     |--- HandshakeStart ------------------>|
//!     |<-- HandshakeStart -------------------|
//!     |--- CryptoInvalidated --------------->|
//!     |<-- CryptoInvalidated ----------------|
//! ```
//!
//! ## Frame Types
//!
//! All frames are CBOR-encoded [`Frame`](crypto_provider::Frame) variants sent over
//! the IPC channel:
//! - **HandshakeStart** — initiates a Noise NN handshake
//! - **HandshakeFinish** — completes the handshake
//! - **TransportFrame** — encrypted payload
//! - **CryptoInvalidated** — signals session loss so both sides reset
//!
//! ## Security Definitions
//!
//! Security Definition SD1:
//! - Attacker Model:
//!   - Attacker has full passive read access to the entire IPC conversation
//! - Security Goal:
//!   - Attacker should not be able to derive any information about the plaintext messages beyond
//!     length and timing.
//!
//! Security Definition SD2:
//! - Attacker Model:
//!   - Attacker has full passive read access to the entire IPC conversation and access to the
//!     session state of one side at time X
//! - Security Goal:
//!   - Attacker should only be able to decrypt messages that were received or sent within the
//!     session that was active at time X
//!
//! Transport keys are per session and are never rotated. A session lasts until either side
//! loses its state. A compromise of a session's keys exposes all messages of that session.

// Ref: http://noiseprotocol.org/noise.html#message-format
const NOISE_MAX_MESSAGE_LEN: usize = 65535;
/// Authentication tag that both supported transport ciphers append to every message.
const NOISE_TAG_LEN: usize = 16;

pub mod crypto_provider;
pub(super) mod handshake;
mod peer_crypto_provider;
mod peer_session;
mod transport_state;

#[cfg(test)]
mod interop_tests;
#[cfg(test)]
mod invariants;
#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod provider_tests;
