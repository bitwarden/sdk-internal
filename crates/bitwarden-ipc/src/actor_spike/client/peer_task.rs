//! A task that owns one peer's crypto provider and does its I/O, without the rest of the client.
//!
//! One task runs per peer. All its inputs arrive on one channel: the app's sends, the frames from
//! the peer, and fired timers. The task applies them one at a time, so the crypto provider needs
//! no lock. For each input, it performs the actions that the crypto provider returns. The task
//! knows the provider only through [`CryptoProvider`], so it is the same code for every
//! encryption scheme.
//!
//! ```text
//!   app's sends ────┐
//!   peer's frames ──┼──► inputs ──► CryptoProvider::handle ──► actions ──┬──► wire to the peer
//!   fired timers ───┘                                                    ├──► delivered payloads
//!        ▲                                                               ├──► send results
//!        └────────────────────── timer task ◄────────────────────────────┘
//! ```

use std::collections::{BTreeMap, HashMap, VecDeque};

use tokio::sync::{mpsc, oneshot};

use crate::actor_spike::traits::crypto_provider::{
    CryptoAction, CryptoEvent, CryptoProvider, Message, SendId, SendResult,
};

pub(crate) enum PeerTaskInput<T> {
    /// The app sends `message` to the peer and waits for the result on `result`.
    Send {
        message: Message,
        result: oneshot::Sender<SendResult>,
    },
    /// A frame from the peer.
    Received(Message),
    /// A timer of the crypto provider fired. `id` identifies its start; see
    /// [`PeerTask::running_timers`].
    TimerFired { timer: T, id: u64 },
}

type Event<Crypto> =
    CryptoEvent<<Crypto as CryptoProvider>::WriteTag, <Crypto as CryptoProvider>::Timer>;
type Action<Crypto> =
    CryptoAction<<Crypto as CryptoProvider>::WriteTag, <Crypto as CryptoProvider>::Timer>;

pub(crate) struct PeerTask<Crypto: CryptoProvider> {
    crypto: Crypto,
    /// This task's own input channel. Timer tasks report a fired timer on it.
    inputs: mpsc::UnboundedSender<PeerTaskInput<Crypto::Timer>>,
    /// Stands in for the communication backend: a send on an unbounded channel completes at once,
    /// in order.
    wire: mpsc::UnboundedSender<Message>,
    /// The payloads from the peer, for the app.
    delivered: mpsc::UnboundedSender<Message>,
    /// The callers of the sends that have not completed yet.
    callers: HashMap<SendId, oneshot::Sender<SendResult>>,
    next_send_id: SendId,
    /// The id of the latest start of each running timer. A timer that was restarted or cancelled
    /// fires with an old id, or is not here, and the task ignores it.
    running_timers: BTreeMap<Crypto::Timer, u64>,
    next_timer_id: u64,
}

impl<Crypto> PeerTask<Crypto>
where
    Crypto: CryptoProvider,
    Crypto::Timer: Send + 'static,
{
    pub(crate) fn new(
        crypto: Crypto,
        inputs: mpsc::UnboundedSender<PeerTaskInput<Crypto::Timer>>,
        wire: mpsc::UnboundedSender<Message>,
        delivered: mpsc::UnboundedSender<Message>,
    ) -> Self {
        Self {
            crypto,
            inputs,
            wire,
            delivered,
            callers: HashMap::new(),
            next_send_id: 0,
            running_timers: BTreeMap::new(),
            next_timer_id: 0,
        }
    }

    /// Runs the peer until `inputs` closes.
    pub(crate) async fn run(
        mut self,
        mut inputs: mpsc::UnboundedReceiver<PeerTaskInput<Crypto::Timer>>,
    ) {
        while let Some(input) = inputs.recv().await {
            if let Some(event) = self.event_for(input) {
                self.handle(event);
            }
        }
    }

    /// Turns an input into an event for the crypto provider. Returns `None` for a timer that was
    /// restarted or cancelled: the provider must not see it.
    fn event_for(&mut self, input: PeerTaskInput<Crypto::Timer>) -> Option<Event<Crypto>> {
        match input {
            PeerTaskInput::Send { message, result } => {
                let id = self.next_send_id;
                self.next_send_id = self.next_send_id.wrapping_add(1);
                self.callers.insert(id, result);
                Some(CryptoEvent::Send { id, message })
            }
            PeerTaskInput::Received(frame) => Some(CryptoEvent::Received(frame)),
            PeerTaskInput::TimerFired { timer, id } => {
                if self.running_timers.get(&timer) != Some(&id) {
                    return None;
                }
                self.running_timers.remove(&timer);
                Some(CryptoEvent::TimerFired(timer))
            }
        }
    }

    /// Applies the event, then the results of the writes it caused. The results go back to the
    /// crypto provider before the next input, so it never sees a later input before the result of
    /// a write it asked for.
    fn handle(&mut self, event: Event<Crypto>) {
        let mut events = VecDeque::from([event]);
        while let Some(event) = events.pop_front() {
            for action in self.crypto.handle(event) {
                if let Some(write_result) = self.perform(action) {
                    events.push_back(write_result);
                }
            }
        }
    }

    /// Performs one action. For a write, returns its result as an event for the crypto provider.
    fn perform(&mut self, action: Action<Crypto>) -> Option<Event<Crypto>> {
        match action {
            CryptoAction::Write { frame, tag } => {
                let ok = self.wire.send(frame).is_ok();
                return Some(CryptoEvent::WriteCompleted { tag, ok });
            }
            CryptoAction::Deliver(message) => {
                let _ = self.delivered.send(message);
            }
            CryptoAction::CompleteSend { id, result } => {
                if let Some(caller) = self.callers.remove(&id) {
                    let _ = caller.send(result);
                }
            }
            CryptoAction::StartTimer { timer, after } => {
                self.next_timer_id += 1;
                let id = self.next_timer_id;
                self.running_timers.insert(timer.clone(), id);
                let inputs = self.inputs.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    let _ = inputs.send(PeerTaskInput::TimerFired { timer, id });
                });
            }
            CryptoAction::CancelTimer(timer) => {
                self.running_timers.remove(&timer);
            }
        }
        None
    }
}
