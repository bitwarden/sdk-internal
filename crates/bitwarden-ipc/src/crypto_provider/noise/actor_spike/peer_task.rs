//! The task that owns one peer's [`PeerSession`] and does its I/O.
//!
//! One task runs per peer. All its inputs arrive on one channel: the app's sends, the frames from
//! the peer, and fired handshake timers. The task applies them one at a time, so the session needs
//! no lock. For each input, it performs the actions that the session returns.
//!
//! ```text
//!   app's sends ────┐
//!   peer's frames ──┼──► inputs ──► PeerSession::handle ──► actions ──┬──► wire to the peer
//!   fired timers ───┘                                                 ├──► delivered payloads
//!        ▲                                                            ├──► send results
//!        └──────────────────── timer task ◄───────────────────────────┘
//! ```

use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

use tokio::sync::{mpsc, oneshot};

use super::{
    noise_crypto::{SnowCrypto, from_wire, to_wire},
    session::{Action, Event, HandshakeNumber, PeerSession, SendError, SendId},
};
use crate::crypto_provider::noise::crypto_provider::Frame as WireFrame;

pub(crate) type SendResult = Result<(), SendError>;

pub(crate) enum PeerTaskInput {
    /// The app sends `plaintext` to the peer and waits for the result on `result`.
    Send {
        plaintext: Vec<u8>,
        result: oneshot::Sender<SendResult>,
    },
    /// The CBOR bytes of a frame from the peer.
    Received(Vec<u8>),
    /// A handshake timer fired. `timer_id` identifies the timer; see [`PeerTask::armed_timer`].
    HandshakeTimerFired {
        timer_id: u64,
        handshake: HandshakeNumber,
    },
}

pub(crate) struct PeerTask {
    session: PeerSession<SnowCrypto>,
    /// This task's own input channel. Timer tasks report a fired timer on it.
    inputs: mpsc::UnboundedSender<PeerTaskInput>,
    /// Stands in for the communication backend: a send on an unbounded channel completes at once,
    /// in order.
    wire: mpsc::UnboundedSender<Vec<u8>>,
    /// The payloads from the peer, for the app.
    delivered: mpsc::UnboundedSender<Vec<u8>>,
    handshake_timeout: Duration,
    /// The callers of the sends that have not completed yet.
    callers: HashMap<SendId, oneshot::Sender<SendResult>>,
    next_send_id: SendId,
    /// The id of the handshake timer that counts. Starting or cancelling a timer changes it, so a
    /// timer that was replaced or cancelled fires with an old id, and the task ignores it.
    armed_timer: u64,
}

impl PeerTask {
    pub(crate) fn new(
        inputs: mpsc::UnboundedSender<PeerTaskInput>,
        wire: mpsc::UnboundedSender<Vec<u8>>,
        delivered: mpsc::UnboundedSender<Vec<u8>>,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            session: PeerSession::new(SnowCrypto),
            inputs,
            wire,
            delivered,
            handshake_timeout,
            callers: HashMap::new(),
            next_send_id: 0,
            armed_timer: 0,
        }
    }

    /// Runs the peer until `inputs` closes.
    pub(crate) async fn run(mut self, mut inputs: mpsc::UnboundedReceiver<PeerTaskInput>) {
        while let Some(input) = inputs.recv().await {
            if let Some(event) = self.event_for(input) {
                self.handle(event);
            }
        }
    }

    /// Turns an input into a session event. Returns `None` for an input that the session must
    /// not see: a frame that does not decode, or a timer that was replaced or cancelled.
    fn event_for(&mut self, input: PeerTaskInput) -> Option<Event<SnowCrypto>> {
        match input {
            PeerTaskInput::Send { plaintext, result } => {
                let id = self.next_send_id;
                self.next_send_id = self.next_send_id.wrapping_add(1);
                self.callers.insert(id, result);
                Some(Event::Send { id, plaintext })
            }
            PeerTaskInput::Received(bytes) => {
                let frame = WireFrame::from_cbor(&bytes).ok()?;
                Some(Event::Received(from_wire(frame)))
            }
            PeerTaskInput::HandshakeTimerFired {
                timer_id,
                handshake,
            } => (timer_id == self.armed_timer).then_some(Event::HandshakeTimerFired(handshake)),
        }
    }

    /// Applies the event, then the results of the writes it caused. The results go back to the
    /// session before the next input, so the session never sees a later input before the result
    /// of a write it asked for.
    fn handle(&mut self, event: Event<SnowCrypto>) {
        let mut events = VecDeque::from([event]);
        while let Some(event) = events.pop_front() {
            for action in self.session.handle(event) {
                if let Some(write_result) = self.perform(action) {
                    events.push_back(write_result);
                }
            }
        }
    }

    /// Performs one action. For a write, returns its result as an event for the session.
    fn perform(&mut self, action: Action<SnowCrypto>) -> Option<Event<SnowCrypto>> {
        match action {
            Action::Write { frame, purpose } => {
                let ok = self.wire.send(to_wire(frame).to_cbor()).is_ok();
                return Some(Event::WriteCompleted { purpose, ok });
            }
            Action::Deliver(plaintext) => {
                let _ = self.delivered.send(plaintext);
            }
            Action::CompleteSend { id, result } => {
                if let Some(caller) = self.callers.remove(&id) {
                    let _ = caller.send(result);
                }
            }
            Action::StartHandshakeTimer(handshake) => {
                self.armed_timer += 1;
                let timer_id = self.armed_timer;
                let inputs = self.inputs.clone();
                let timeout = self.handshake_timeout;
                tokio::spawn(async move {
                    tokio::time::sleep(timeout).await;
                    let _ = inputs.send(PeerTaskInput::HandshakeTimerFired {
                        timer_id,
                        handshake,
                    });
                });
            }
            Action::CancelHandshakeTimer => self.armed_timer += 1,
        }
        None
    }
}
