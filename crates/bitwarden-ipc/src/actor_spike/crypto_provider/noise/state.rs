//! The state of [`NoiseCryptoProvider`], its events and actions, and the frames it sends.
//!
//! The trait impls of [`NoiseCryptoProvider`] are written by hand: see the comment above them.

use std::collections::VecDeque;

use super::handshake_crypto::NoiseHandshakeCrypto;
use crate::actor_spike::traits::crypto_provider::{SendError, SendId};

/// Numbers the handshakes that this peer started or answered, starting at 1.
///
/// The handshake timer and the writes of handshake frames carry the number of their handshake. A
/// timer or a write result with an older number belongs to a handshake that was replaced, and the
/// session ignores it.
pub(crate) type HandshakeNumber = u8;

/// Sends that wait for the session's keys, oldest first. The fields of [`NoiseSessionState`] spell
/// the type out, because `derive` adds trait bounds only for associated types that it sees.
pub(crate) type WaitingSends<Keys> = VecDeque<(SendId, <Keys as NoiseHandshakeCrypto>::Plaintext)>;

/// A Noise frame. It maps one to one to the wire `Frame` of the crate's Noise crypto provider
/// (see [`to_wire`](super::snow_crypto::to_wire)).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum NoiseFrame<Keys: NoiseHandshakeCrypto> {
    HandshakeStart(Keys::StartMessage),
    HandshakeFinish(Keys::FinishMessage),
    Transport(Keys::Ciphertext),
    /// Tells the peer that this peer has no session that matches the peer's frame.
    CryptoInvalidated,
}

/// Why the session asked for a write. The client reports the result of the write with the
/// same value, so that the session knows which send or handshake the result belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum WritePurpose {
    /// The transport frame of a send from the app. The result of the write is the result of the
    /// send.
    Send(SendId),
    /// This peer's HandshakeStart, as initiator.
    HandshakeStart(HandshakeNumber),
    /// This peer's HandshakeFinish, as responder.
    HandshakeFinish(HandshakeNumber),
    /// A CryptoInvalidated. The session ignores the result.
    CryptoInvalidated,
}

/// Something that happened to the session.
pub(crate) enum NoiseEvent<Keys: NoiseHandshakeCrypto> {
    /// The app sends `plaintext` to the peer.
    Send {
        id: SendId,
        plaintext: Keys::Plaintext,
    },
    /// A frame from the peer.
    Received(NoiseFrame<Keys>),
    /// The handshake timer that was started for this handshake fired.
    HandshakeTimerFired(HandshakeNumber),
    /// A write that the session asked for completed.
    WriteCompleted { purpose: WritePurpose, ok: bool },
    /// The client stops. Waiting sends fail. The session itself stays: if a pending handshake were
    /// dropped, its HandshakeStart could still be in flight, and the peer's answer would then
    /// reach a session with other keys.
    Stop,
}

/// Something the client must do for the session.
///
/// Not `Debug` or `Eq`: a derive cannot bound `NoiseFrame<Keys>`, which needs the crypto's
/// associated types to implement the traits.
pub(crate) enum NoiseAction<Keys: NoiseHandshakeCrypto> {
    /// Write the frame to the backend, after all earlier writes, and report the result as
    /// [`NoiseEvent::WriteCompleted`] with the same purpose.
    Write {
        frame: NoiseFrame<Keys>,
        purpose: WritePurpose,
    },
    /// Deliver the payload to the app.
    Deliver(Keys::Plaintext),
    /// Give the result of a send to the app.
    CompleteSend {
        id: SendId,
        result: Result<(), SendError>,
    },
    /// Start the handshake timer for this handshake. It replaces a timer that runs.
    StartHandshakeTimer(HandshakeNumber),
    CancelHandshakeTimer,
}

/// The state of the session. See the module doc for the transitions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum NoiseSessionState<Keys: NoiseHandshakeCrypto> {
    /// No keys and no handshake.
    Idle,
    /// This peer sent a HandshakeStart and waits for the HandshakeFinish.
    Initiating {
        initiator: Keys::Initiator,
        /// The HandshakeStart this peer sent. It is compared with the peer's HandshakeStart when
        /// both peers start a handshake at the same time.
        my_start: Keys::StartMessage,
        waiting_sends: VecDeque<(SendId, Keys::Plaintext)>,
        /// Transport frames from the peer that arrived during the handshake, oldest first. They
        /// are decrypted with the new keys once the handshake ends.
        buffered_frames: VecDeque<Keys::Ciphertext>,
    },
    /// This peer answered the peer's HandshakeStart and has keys. The write of the
    /// HandshakeFinish has not completed, so sends wait: if the write fails, the peer never gets
    /// these keys.
    Responding {
        transport: Keys::Transport,
        waiting_sends: VecDeque<(SendId, Keys::Plaintext)>,
    },
    /// Both peers have the same keys.
    Established { transport: Keys::Transport },
}

/// One peer's session: the crypto, the state, and the number of the latest handshake.
pub(crate) struct NoiseCryptoProvider<Keys: NoiseHandshakeCrypto> {
    pub(crate) keys: Keys,
    pub(crate) state: NoiseSessionState<Keys>,
    /// The number of the latest handshake this peer started or answered. 0 before the first one.
    pub(crate) handshake_number: HandshakeNumber,
}

// The trait impls below are written by hand. `derive` would bound only `Keys`, and `Keys: Clone`
// does not make `NoiseSessionState<Keys>: Clone`: that needs the crypto's associated types to be
// `Clone`.
impl<Keys> Clone for NoiseCryptoProvider<Keys>
where
    Keys: NoiseHandshakeCrypto + Clone,
    NoiseSessionState<Keys>: Clone,
{
    fn clone(&self) -> Self {
        Self {
            keys: self.keys.clone(),
            state: self.state.clone(),
            handshake_number: self.handshake_number,
        }
    }
}

impl<Keys> std::fmt::Debug for NoiseCryptoProvider<Keys>
where
    Keys: NoiseHandshakeCrypto + std::fmt::Debug,
    NoiseSessionState<Keys>: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseCryptoProvider")
            .field("keys", &self.keys)
            .field("state", &self.state)
            .field("handshake_number", &self.handshake_number)
            .finish()
    }
}

impl<Keys> PartialEq for NoiseCryptoProvider<Keys>
where
    Keys: NoiseHandshakeCrypto + PartialEq,
    NoiseSessionState<Keys>: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.keys == other.keys
            && self.state == other.state
            && self.handshake_number == other.handshake_number
    }
}

impl<Keys> Eq for NoiseCryptoProvider<Keys>
where
    Keys: NoiseHandshakeCrypto + Eq,
    NoiseSessionState<Keys>: Eq,
{
}

impl<Keys> std::hash::Hash for NoiseCryptoProvider<Keys>
where
    Keys: NoiseHandshakeCrypto + std::hash::Hash,
    NoiseSessionState<Keys>: std::hash::Hash,
{
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.keys.hash(state);
        self.state.hash(state);
        self.handshake_number.hash(state);
    }
}

impl<Keys: NoiseHandshakeCrypto + Default> Default for NoiseCryptoProvider<Keys> {
    fn default() -> Self {
        Self::new(Keys::default())
    }
}
