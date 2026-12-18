//! Invariant checks shared by the two-client tests over a [`PumpedNetwork`].
//!
//! Each two-client test ends with one check that these invariants hold for the whole run, not
//! only for the outcome the test is about:
//!
//! - wire: every message a client sends parses as a [`Frame`], so no application payload goes out
//!   in cleartext (I3); every TransportFrame fits in one Noise message (I12); a side's
//!   TransportFrame nonces increase between its handshake frames (I4); no handshake message
//!   repeats, so every handshake uses fresh ephemeral keys (I7); a side never answers a
//!   CryptoInvalidated with a CryptoInvalidated (I8);
//! - sends: every send ends within a bounded time (I11); a side delivers only payloads whose send
//!   returned Ok, in the order the sends returned, each at most once (I5); every payload whose send
//!   returned Ok is delivered, unless the test names it as lost (I13);
//! - end state: no client stops without a local fault (I14); both sides agree on whether a session
//!   exists (I9 at quiescence); a message in each direction gets through, so the keys agree (I1,
//!   I9).
//!
//! The run-specific parts (clients, sessions, the round trip) live in each test module.
//!
//! [`PumpedNetwork`]: crate::traits::PumpedNetwork

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::task::JoinHandle;

use super::{NOISE_MAX_MESSAGE_LEN, crypto_provider::Frame};
use crate::{
    SendError,
    traits::{Side, WireEvent},
};

/// How long the end-of-test check waits for sends that are still running. Covers a wait on a
/// pending handshake followed by a handshake of its own, each bounded by the 1s handshake
/// timeout.
pub(super) const SEND_BOUND: Duration = Duration::from_secs(5);

/// How one recorded send ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// Still running.
    Pending,
    /// Returned Ok, as the n-th Ok send of its side.
    Ok(usize),
    /// Returned an error.
    Err,
    /// Dropped before it returned.
    Cancelled,
}

#[derive(Default)]
struct Records {
    sends: Vec<(u8, Outcome)>,
    oks: usize,
}

/// Every send one side started, and how each ended. Clones share the records.
#[derive(Clone, Default)]
pub(super) struct SendLedger(Arc<Mutex<Records>>);

/// Marks a send as cancelled if its task is dropped before the send returns.
struct Recording {
    ledger: SendLedger,
    index: usize,
}

impl Drop for Recording {
    fn drop(&mut self) {
        let mut records = self.ledger.0.lock().unwrap();
        let outcome = &mut records.sends[self.index].1;
        if *outcome == Outcome::Pending {
            *outcome = Outcome::Cancelled;
        }
    }
}

impl SendLedger {
    /// Spawns `send` and records its result under `payload`.
    pub(super) fn spawn<F>(&self, payload: u8, send: F) -> JoinHandle<Result<(), SendError>>
    where
        F: Future<Output = Result<(), SendError>> + Send + 'static,
    {
        let index = {
            let mut records = self.0.lock().unwrap();
            records.sends.push((payload, Outcome::Pending));
            records.sends.len() - 1
        };
        let recording = Recording {
            ledger: self.clone(),
            index,
        };

        tokio::spawn(async move {
            let result = send.await;
            let mut records = recording.ledger.0.lock().unwrap();
            let outcome = match result {
                Ok(()) => {
                    records.oks += 1;
                    Outcome::Ok(records.oks)
                }
                Err(_) => Outcome::Err,
            };
            records.sends[recording.index].1 = outcome;
            drop(records);
            result
        })
    }

    /// Returns the payloads still being sent.
    fn pending(&self) -> Vec<u8> {
        self.0
            .lock()
            .unwrap()
            .sends
            .iter()
            .filter(|(_, outcome)| *outcome == Outcome::Pending)
            .map(|(payload, _)| *payload)
            .collect()
    }

    /// Returns the payloads whose send returned Ok, in the order the sends returned.
    fn ok_in_order(&self) -> Vec<u8> {
        let records = self.0.lock().unwrap();
        let mut oks: Vec<_> = records
            .sends
            .iter()
            .filter_map(|(payload, outcome)| match outcome {
                Outcome::Ok(n) => Some((*n, *payload)),
                _ => None,
            })
            .collect();
        oks.sort();
        oks.into_iter().map(|(_, payload)| payload).collect()
    }
}

/// Waits [`SEND_BOUND`] and asserts that every recorded send ended (I11).
pub(super) async fn assert_sends_end(ledgers: [(Side, &SendLedger); 2]) {
    tokio::time::sleep(SEND_BOUND).await;
    for (side, ledger) in ledgers {
        assert_eq!(
            ledger.pending(),
            Vec::<u8>::new(),
            "I11: sends from {side:?} still running after {SEND_BOUND:?}"
        );
    }
}

/// Asserts what `to` delivered against what its peer sent (I2, I5, I6, I13). `lost` names the
/// payloads whose send returned Ok and that are expected to be lost.
pub(super) fn assert_deliveries(to: Side, sender: &SendLedger, delivered: &[u8], lost: &[u8]) {
    let sent = sender.ok_in_order();

    // Delivered payloads are an ordered subsequence of the Ok sends, each at most once.
    let mut rest = sent.iter();
    for payload in delivered {
        assert!(
            rest.any(|sent| sent == payload),
            "I5/I6: {to:?} delivered {payload} out of order, twice, or without an Ok send; Ok \
             sends {sent:?}, delivered {delivered:?}"
        );
    }

    // Every Ok send is delivered, unless the test names it as lost.
    let undelivered: Vec<u8> = sent
        .iter()
        .filter(|payload| !delivered.contains(payload))
        .copied()
        .collect();
    let expected: Vec<u8> = sent
        .iter()
        .filter(|payload| lost.contains(payload))
        .copied()
        .collect();
    assert_eq!(
        undelivered, expected,
        "I13: Ok sends to {to:?} that were not delivered"
    );
}

/// Asserts the invariants that the wire alone shows (I3, I4, I7, I8, I12).
pub(super) fn assert_wire(wire: &[WireEvent]) {
    let mut last_nonce: HashMap<Side, u64> = HashMap::new();
    let mut handshake_frames = HashSet::new();
    // The side the last pumped CryptoInvalidated went to, until the next pump.
    let mut invalidated: Option<Side> = None;

    for (step, event) in wire.iter().enumerate() {
        match event {
            WireEvent::Pumped { to, message } => {
                invalidated = matches!(
                    Frame::from_cbor(&message.payload),
                    Ok(Frame::CryptoInvalidated)
                )
                .then_some(*to);
            }
            WireEvent::Sent { from, message } => {
                let frame = Frame::from_cbor(&message.payload).unwrap_or_else(|()| {
                    panic!("I3: wire step {step}: {from:?} sent a message that is not a frame")
                });
                match frame {
                    Frame::HandshakeStart(start) => {
                        last_nonce.remove(from);
                        assert!(
                            handshake_frames.insert(start.noise_frame),
                            "I7: wire step {step}: {from:?} repeated a HandshakeStart"
                        );
                    }
                    Frame::HandshakeFinish(finish) => {
                        last_nonce.remove(from);
                        assert!(
                            handshake_frames.insert(finish.noise_frame),
                            "I7: wire step {step}: {from:?} repeated a HandshakeFinish"
                        );
                    }
                    Frame::TransportFrame(transport) => {
                        assert!(
                            transport.payload.len() <= NOISE_MAX_MESSAGE_LEN,
                            "I12: wire step {step}: {from:?} sent a TransportFrame of {} bytes",
                            transport.payload.len()
                        );
                        if let Some(last) = last_nonce.insert(*from, transport.nonce) {
                            assert!(
                                transport.nonce > last,
                                "I4: wire step {step}: {from:?} sent nonce {} after {last}",
                                transport.nonce
                            );
                        }
                    }
                    Frame::CryptoInvalidated => {
                        assert_ne!(
                            invalidated,
                            Some(*from),
                            "I8: wire step {step}: {from:?} answered a CryptoInvalidated with one"
                        );
                    }
                }
            }
        }
    }
}
