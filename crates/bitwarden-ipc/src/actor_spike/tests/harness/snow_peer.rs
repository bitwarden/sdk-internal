//! [`SnowPeer`]: one Noise crypto provider with the real keys and no task around it.

use std::collections::VecDeque;

use crate::actor_spike::{
    crypto_provider::noise::{
        NoiseAction, NoiseCryptoProvider, NoiseEvent, NoiseSessionState,
        snow_crypto::{SnowCrypto, from_wire, to_wire},
    },
    traits::crypto_provider::{Message, SendId},
};

/// One peer with the real crypto and no peer task. Every write succeeds at once, and its CBOR
/// bytes wait in `written` until [`exchange_frames`] moves them.
pub(crate) struct SnowPeer {
    pub(crate) provider: NoiseCryptoProvider<SnowCrypto>,
    pub(crate) delivered: Vec<Vec<u8>>,
    /// The id of each completed send, and whether it succeeded.
    pub(crate) send_results: Vec<(SendId, bool)>,
    pub(crate) written: VecDeque<Vec<u8>>,
}

impl SnowPeer {
    pub(crate) fn new() -> Self {
        Self {
            provider: NoiseCryptoProvider::new(SnowCrypto),
            delivered: Vec::new(),
            send_results: Vec::new(),
            written: VecDeque::new(),
        }
    }

    pub(crate) fn send(&mut self, id: SendId, plaintext: &[u8]) {
        self.handle(NoiseEvent::Send {
            id,
            plaintext: Message::new(plaintext.to_vec(), None),
        });
    }

    pub(crate) fn receive(&mut self, bytes: &[u8]) {
        let frame = from_wire(&Message::new(bytes.to_vec(), None)).expect("valid CBOR");
        self.handle(NoiseEvent::Received(frame));
    }

    /// Applies the event, then the results of the writes it caused.
    fn handle(&mut self, event: NoiseEvent<SnowCrypto>) {
        let mut events = VecDeque::from([event]);
        while let Some(event) = events.pop_front() {
            for action in self.provider.handle(event) {
                match action {
                    NoiseAction::Write { frame, purpose } => {
                        self.written.push_back(to_wire(frame).payload);
                        events.push_back(NoiseEvent::WriteCompleted { purpose, ok: true });
                    }
                    NoiseAction::Deliver(message) => self.delivered.push(message.payload),
                    NoiseAction::CompleteSend { id, result } => {
                        self.send_results.push((id, result.is_ok()))
                    }
                    NoiseAction::StartHandshakeTimer(_) | NoiseAction::CancelHandshakeTimer => {}
                }
            }
        }
    }

    pub(crate) fn is_established(&self) -> bool {
        matches!(self.provider.state, NoiseSessionState::Established { .. })
    }
}

/// Moves the frames that each peer wrote to the other peer, until no frame is left.
pub(crate) fn exchange_frames(a: &mut SnowPeer, b: &mut SnowPeer) {
    while !a.written.is_empty() || !b.written.is_empty() {
        while let Some(bytes) = a.written.pop_front() {
            b.receive(&bytes);
        }
        while let Some(bytes) = b.written.pop_front() {
            a.receive(&bytes);
        }
    }
}
