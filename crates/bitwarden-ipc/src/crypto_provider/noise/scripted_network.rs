//! A two-peer IPC network for tests that holds every frame until the test delivers it, and an
//! explorer that runs a scenario once for every delivery order.
//!
//! ```text
//!           send                       deliver
//!  peer A ───────▶ [ AToB queue ] ───────▶ peer B
//!  peer A ◀─────── [ BToA queue ] ◀─────── peer B
//!          deliver                      send
//! ```
//!
//! Each delivery is a choice: which queue the next frame comes from, and whether both peers
//! finish processing it before the next one lands. [`for_every_interleaving`] runs a scenario once
//! per sequence of choices.
//!
//! Runs replay exactly. Tests use a paused tokio clock (`#[tokio::test(start_paused = true)]`), so
//! [`settle`] returns once every task is idle and timeouts elapse instantly. Noise keys come from
//! the seeded test RNG.

use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Future,
    rc::Rc,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::broadcast;

use super::crypto_provider::Frame;
use crate::{
    endpoint::Source,
    message::{IncomingMessage, OutgoingMessage},
    traits::{CommunicationBackend, CommunicationBackendReceiver},
};

// Network

/// Direction of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Link {
    AToB,
    BToA,
}

/// Frames sent on one link and not yet delivered.
struct Queue {
    frames: Mutex<VecDeque<OutgoingMessage>>,
    /// Inbox of the receiving peer.
    inbox: broadcast::Sender<IncomingMessage>,
}

impl Queue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            frames: Mutex::new(VecDeque::new()),
            inbox: broadcast::channel(64).0,
        })
    }

    fn frames(&self) -> std::sync::MutexGuard<'_, VecDeque<OutgoingMessage>> {
        self.frames
            .lock()
            .expect("Queue lock should not be poisoned")
    }

    /// Moves the oldest frame into the receiving peer's inbox.
    fn deliver_next(&self) {
        let message = self
            .frames()
            .pop_front()
            .expect("Queue should hold a frame");
        // Both peers address each other as `DesktopMain`, so each keys its session by it.
        let _ = self.inbox.send(IncomingMessage {
            payload: message.payload,
            destination: message.destination,
            source: Source::DesktopMain,
            topic: message.topic,
        });
    }
}

/// The network between peer A and peer B.
pub(super) struct ScriptedNetwork {
    a_to_b: Arc<Queue>,
    b_to_a: Arc<Queue>,
}

impl ScriptedNetwork {
    /// Returns the network and the backends for peer A and peer B.
    pub(super) fn new() -> (Self, ScriptedBackend, ScriptedBackend) {
        let a_to_b = Queue::new();
        let b_to_a = Queue::new();
        let a = ScriptedBackend {
            outgoing: a_to_b.clone(),
            incoming: b_to_a.clone(),
        };
        let b = ScriptedBackend {
            outgoing: b_to_a.clone(),
            incoming: a_to_b.clone(),
        };
        (Self { a_to_b, b_to_a }, a, b)
    }

    /// Delivers frames, one `scheduler` pick at a time, until no frame is left after every timer
    /// has fired.
    pub(super) async fn run(&self, scheduler: &Scheduler) {
        let mut settle_first = true;
        loop {
            if settle_first {
                settle().await;
            }

            let mut options = self.options();
            if options.is_empty() {
                // Let handshake timeouts fire; they may send more frames.
                tokio::time::sleep(IDLE_WAIT).await;
                options = self.options();
            }
            let Some(delivery) = scheduler.pick(options) else {
                return;
            };

            self.queue(delivery.link).deliver_next();
            settle_first = delivery.settle;
        }
    }

    /// The deliveries possible now, the default first: the oldest frame of each non-empty queue,
    /// settled; then, when more than one frame waits, the same frames unsettled.
    fn options(&self) -> Vec<Delivery> {
        let mut options = Vec::new();
        let mut waiting = 0;
        for link in [Link::AToB, Link::BToA] {
            let frames = self.queue(link).frames();
            waiting += frames.len();
            if let Some(message) = frames.front() {
                options.push(Delivery {
                    link,
                    frame: frame_kind(&message.payload),
                    settle: true,
                });
            }
        }

        if waiting > 1 {
            let unsettled: Vec<Delivery> = options
                .iter()
                .map(|delivery| Delivery {
                    settle: false,
                    ..*delivery
                })
                .collect();
            options.extend(unsettled);
        }
        options
    }

    fn queue(&self, link: Link) -> &Queue {
        match link {
            Link::AToB => &self.a_to_b,
            Link::BToA => &self.b_to_a,
        }
    }
}

/// Virtual time that outlasts every IPC timer.
const IDLE_WAIT: Duration = Duration::from_secs(10);

/// Returns once every other task on the paused runtime is idle.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

fn frame_kind(payload: &[u8]) -> &'static str {
    match Frame::from_cbor(payload) {
        Ok(Frame::HandshakeStart(_)) => "Start",
        Ok(Frame::HandshakeFinish(_)) => "Finish",
        Ok(Frame::TransportFrame(_)) => "Transport",
        Ok(Frame::CryptoInvalidated) => "Invalidated",
        Err(()) => "Malformed",
    }
}

/// One peer's end of the network.
pub(super) struct ScriptedBackend {
    outgoing: Arc<Queue>,
    incoming: Arc<Queue>,
}

pub(super) struct ScriptedReceiver(tokio::sync::Mutex<broadcast::Receiver<IncomingMessage>>);

impl CommunicationBackend for ScriptedBackend {
    type SendError = ();
    type Receiver = ScriptedReceiver;

    async fn send(&self, message: OutgoingMessage) -> Result<(), ()> {
        self.outgoing.frames().push_back(message);
        Ok(())
    }

    async fn subscribe(&self) -> ScriptedReceiver {
        ScriptedReceiver(tokio::sync::Mutex::new(self.incoming.inbox.subscribe()))
    }
}

impl CommunicationBackendReceiver for ScriptedReceiver {
    type ReceiveError = ();

    async fn receive(&self) -> Result<IncomingMessage, ()> {
        self.0.lock().await.recv().await.map_err(|_| ())
    }
}

// Explorer

/// One frame delivery.
#[derive(Debug, Clone, Copy)]
pub(super) struct Delivery {
    link: Link,
    /// Kind of the frame, e.g. `Start`.
    #[allow(dead_code, reason = "Read through Debug in failure reports")]
    frame: &'static str,
    /// Both peers finish processing this frame before the next delivery.
    settle: bool,
}

/// Picks each delivery by its index among the network's options: the forced index at each step,
/// then the default (index 0). Records every pick.
#[derive(Clone, Default)]
pub(super) struct Scheduler(Rc<RefCell<Schedule>>);

#[derive(Default)]
struct Schedule {
    /// Option index to pick at each step.
    forced: Vec<usize>,
    /// Per step, the delivery picked and the number of options.
    picks: Vec<(Delivery, usize)>,
}

impl Scheduler {
    fn forcing(forced: Vec<usize>) -> Self {
        Self(Rc::new(RefCell::new(Schedule {
            forced,
            picks: Vec::new(),
        })))
    }

    /// Returns the next delivery, or `None` when there are no options.
    fn pick(&self, options: Vec<Delivery>) -> Option<Delivery> {
        if options.is_empty() {
            return None;
        }

        let mut schedule = self.0.borrow_mut();
        let index = schedule
            .forced
            .get(schedule.picks.len())
            .copied()
            .unwrap_or(0);
        let delivery = *options
            .get(index)
            .expect("Replay should offer the forced option");
        schedule.picks.push((delivery, options.len()));
        Some(delivery)
    }

    fn picks(&self) -> Vec<(Delivery, usize)> {
        self.0.borrow().picks.clone()
    }
}

/// A delivery order for which the scenario failed.
#[derive(Debug)]
#[allow(dead_code, reason = "Read through Debug in failure reports")]
pub(super) struct Failure {
    seed: u8,
    deliveries: Vec<Delivery>,
}

/// Upper bound on scenario runs per seed.
const MAX_RUNS: usize = 10_000;

/// Runs `scenario` once per seed and per delivery order. Returns the orders for which it returned
/// `false`.
///
/// Depth-first: a run follows a forced prefix of picks, then defaults. Every step past the prefix
/// queues one new run per other option at that step.
pub(super) async fn for_every_interleaving<F, Fut>(
    seeds: std::ops::Range<u8>,
    scenario: F,
) -> Vec<Failure>
where
    F: Fn(Scheduler) -> Fut,
    Fut: Future<Output = bool>,
{
    let mut failures = Vec::new();

    for seed in seeds {
        let mut queued: Vec<Vec<usize>> = vec![Vec::new()];
        let mut runs = 0;
        while let Some(forced) = queued.pop() {
            runs += 1;
            assert!(runs <= MAX_RUNS, "Too many delivery orders to explore");

            bitwarden_random::set_seed_raw([seed; 32]);
            let scheduler = Scheduler::forcing(forced.clone());
            let passed = scenario(scheduler.clone()).await;
            let picks = scheduler.picks();

            for (step, &(_, option_count)) in picks.iter().enumerate().skip(forced.len()) {
                for index in 1..option_count {
                    let mut order = forced.clone();
                    order.resize(step, 0);
                    order.push(index);
                    queued.push(order);
                }
            }

            if !passed {
                let deliveries = picks.into_iter().map(|(delivery, _)| delivery).collect();
                failures.push(Failure { seed, deliveries });
            }
        }
    }

    bitwarden_random::clear_seed();
    failures
}
