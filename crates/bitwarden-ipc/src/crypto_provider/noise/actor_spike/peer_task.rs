//! The task that owns one peer's session and does its I/O.
//!
//! One task runs per peer. All its inputs arrive on one channel: the app's sends, the frames from
//! the peer, and fired timers. The task applies them one at a time, so the session needs no lock.
//! For each input, it performs the actions that the session returns. The task knows the session
//! only through [`SessionProtocol`], so it is the same code for every encryption scheme.
//!
//! ```text
//!   app's sends ────┐
//!   peer's frames ──┼──► inputs ──► SessionProtocol::handle ──► actions ──┬──► wire to the peer
//!   fired timers ───┘                                                     ├──► delivered payloads
//!        ▲                                                                ├──► send results
//!        └────────────────────── timer task ◄─────────────────────────────┘
//! ```

use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

use tokio::sync::{mpsc, oneshot};

use super::session_protocol::{
    Message, ProtocolAction, ProtocolEvent, SendId, SendResult, SessionProtocol,
};

pub(crate) enum PeerTaskInput<T> {
    /// The app sends `message` to the peer and waits for the result on `result`.
    Send {
        message: Message,
        result: oneshot::Sender<SendResult>,
    },
    /// A frame from the peer.
    Received(Message),
    /// The session's timer fired. `timer_id` identifies the timer; see [`PeerTask::armed_timer`].
    TimerFired { timer_id: u64, tag: T },
}

type Event<P> = ProtocolEvent<<P as SessionProtocol>::WriteTag, <P as SessionProtocol>::TimerTag>;
type Action<P> = ProtocolAction<<P as SessionProtocol>::WriteTag, <P as SessionProtocol>::TimerTag>;

pub(crate) struct PeerTask<P: SessionProtocol> {
    session: P,
    /// This task's own input channel. Timer tasks report a fired timer on it.
    inputs: mpsc::UnboundedSender<PeerTaskInput<P::TimerTag>>,
    /// Stands in for the communication backend: a send on an unbounded channel completes at once,
    /// in order.
    wire: mpsc::UnboundedSender<Message>,
    /// The payloads from the peer, for the app.
    delivered: mpsc::UnboundedSender<Message>,
    timeout: Duration,
    /// The callers of the sends that have not completed yet.
    callers: HashMap<SendId, oneshot::Sender<SendResult>>,
    next_send_id: SendId,
    /// The id of the timer that counts. Starting or cancelling a timer changes it, so a timer that
    /// was replaced or cancelled fires with an old id, and the task ignores it.
    armed_timer: u64,
}

impl<P> PeerTask<P>
where
    P: SessionProtocol,
    P::TimerTag: Send + 'static,
{
    pub(crate) fn new(
        session: P,
        inputs: mpsc::UnboundedSender<PeerTaskInput<P::TimerTag>>,
        wire: mpsc::UnboundedSender<Message>,
        delivered: mpsc::UnboundedSender<Message>,
        timeout: Duration,
    ) -> Self {
        Self {
            session,
            inputs,
            wire,
            delivered,
            timeout,
            callers: HashMap::new(),
            next_send_id: 0,
            armed_timer: 0,
        }
    }

    /// Runs the peer until `inputs` closes.
    pub(crate) async fn run(
        mut self,
        mut inputs: mpsc::UnboundedReceiver<PeerTaskInput<P::TimerTag>>,
    ) {
        while let Some(input) = inputs.recv().await {
            if let Some(event) = self.event_for(input) {
                self.handle(event);
            }
        }
    }

    /// Turns an input into a session event. Returns `None` for a timer that was replaced or
    /// cancelled: the session must not see it.
    fn event_for(&mut self, input: PeerTaskInput<P::TimerTag>) -> Option<Event<P>> {
        match input {
            PeerTaskInput::Send { message, result } => {
                let id = self.next_send_id;
                self.next_send_id = self.next_send_id.wrapping_add(1);
                self.callers.insert(id, result);
                Some(ProtocolEvent::Send { id, message })
            }
            PeerTaskInput::Received(frame) => Some(ProtocolEvent::Received(frame)),
            PeerTaskInput::TimerFired { timer_id, tag } => {
                (timer_id == self.armed_timer).then_some(ProtocolEvent::TimerFired(tag))
            }
        }
    }

    /// Applies the event, then the results of the writes it caused. The results go back to the
    /// session before the next input, so the session never sees a later input before the result
    /// of a write it asked for.
    fn handle(&mut self, event: Event<P>) {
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
    fn perform(&mut self, action: Action<P>) -> Option<Event<P>> {
        match action {
            ProtocolAction::Write { frame, tag } => {
                let ok = self.wire.send(frame).is_ok();
                return Some(ProtocolEvent::WriteCompleted { tag, ok });
            }
            ProtocolAction::Deliver(message) => {
                let _ = self.delivered.send(message);
            }
            ProtocolAction::CompleteSend { id, result } => {
                if let Some(caller) = self.callers.remove(&id) {
                    let _ = caller.send(result);
                }
            }
            ProtocolAction::StartTimer(tag) => {
                self.armed_timer += 1;
                let timer_id = self.armed_timer;
                let inputs = self.inputs.clone();
                let timeout = self.timeout;
                tokio::spawn(async move {
                    tokio::time::sleep(timeout).await;
                    let _ = inputs.send(PeerTaskInput::TimerFired { timer_id, tag });
                });
            }
            ProtocolAction::CancelTimer => self.armed_timer += 1,
        }
        None
    }
}
