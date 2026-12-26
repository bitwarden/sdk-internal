//! The driver: the async layer around a peer. Each peer runs in its own task. The task takes the
//! inputs of the peer from a channel, calls the handle function of `peer.rs`, and performs
//! the outputs: it sends frames to the network, starts and stops the retry timer, and tells the
//! app. The app waits in `PeerDriver::send` until the outcome of the send is known.
//!
//! In a real crate, this file is production code, like `peer.rs`.

use std::time::Duration;

use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

use crate::peer::{Address, Frame, Input, Message, Output};

/// The time after which a peer sends a message again.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "only a test starts a peer with a real timer")
)]
pub const RETRY_AFTER: Duration = Duration::from_secs(1);

/// The handle function of a peer version, for example `Peer::handle`.
pub type HandleFn<State> = fn(&State, &Input) -> (State, Vec<Output>);

/// A frame that a peer sends, with the address of the sender and of the receiver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub from: Address,
    pub to: Address,
    pub frame: Frame,
}

/// What a peer tells the app, besides the outcome of a send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppEvent {
    /// The peer `at` got `message`.
    Delivered { at: Address, message: Message },
}

/// Why a send did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The peer rejected the send, because it still waits for the acknowledgement of an earlier
    /// message.
    Busy,
    /// The peer stopped sending the message, because no acknowledgement came after
    /// `MAX_ATTEMPTS` attempts.
    GaveUp,
}

/// The retry timer of one peer.
pub trait RetryTimer: Send {
    /// Starts the timer, or starts it again when it runs. When the timer fires, it calls
    /// [`Fire::fire`].
    fn start(&mut self, fire: Fire);
    /// Stops the timer. A stopped timer does not fire.
    fn stop(&mut self);
}

/// The retry timer of a real peer: a tokio task that sleeps for [`RETRY_AFTER`].
#[derive(Default)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "only a test starts a peer with a real timer")
)]
pub struct TokioTimer {
    task: Option<JoinHandle<()>>,
}

impl RetryTimer for TokioTimer {
    fn start(&mut self, fire: Fire) {
        self.stop();
        self.task = Some(tokio::spawn(async move {
            tokio::time::sleep(RETRY_AFTER).await;
            fire.fire().await;
        }));
    }

    fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Where a driver sends the outputs of its peer.
pub struct Outputs {
    /// The frames that the peer sends.
    pub network: mpsc::UnboundedSender<Outgoing>,
    /// What the peer tells the app.
    pub app: mpsc::UnboundedSender<AppEvent>,
    /// The retry timer of the peer.
    pub timer: Box<dyn RetryTimer>,
}

/// What a driver gets from the app, the network, or the retry timer.
enum Request {
    /// The app asks the peer to send `message` to `to`. The driver keeps `outcome` until the
    /// outcome of the send is known.
    Send {
        to: Address,
        message: Message,
        outcome: oneshot::Sender<Result<(), SendError>>,
    },
    /// Another input for the peer. The driver tells `handled` when it performed the outputs of
    /// the input.
    Other {
        input: Input,
        handled: oneshot::Sender<()>,
    },
}

/// Fires the retry timer of one peer: it gives the peer a timeout.
pub struct Fire {
    requests: mpsc::WeakUnboundedSender<Request>,
}

impl Fire {
    /// Gives the peer a timeout. Returns when the driver performed the outputs of the timeout.
    pub async fn fire(self) {
        if let Some(requests) = self.requests.upgrade() {
            handle(&requests, Input::Timeout).await;
        }
    }
}

/// A running peer. Dropping it stops its task.
pub struct PeerDriver {
    requests: mpsc::UnboundedSender<Request>,
}

impl PeerDriver {
    /// Starts the peer `address` in `initial`, in its own task. `handle` is the handle function of
    /// the peer version.
    pub fn start<State: Send + 'static>(
        address: Address,
        handle: HandleFn<State>,
        initial: State,
        outputs: Outputs,
    ) -> PeerDriver {
        let (requests, receiver) = mpsc::unbounded_channel();
        let task = Task {
            address,
            handle,
            state: initial,
            outputs,
            fire: requests.downgrade(),
            waiting: Vec::new(),
        };
        tokio::spawn(task.run(receiver));
        PeerDriver { requests }
    }

    /// The app asks the peer to send `message` to the peer `to`. Returns when the outcome of the
    /// send is known:
    ///
    /// - `Ok(())` when the other peer acknowledges the message.
    /// - `Err(SendError::GaveUp)` when no acknowledgement comes after `MAX_ATTEMPTS` attempts.
    /// - `Err(SendError::Busy)` at once, when the peer still waits for the acknowledgement of an
    ///   earlier message.
    pub async fn send(&self, to: Address, message: Message) -> Result<(), SendError> {
        let (outcome, result) = oneshot::channel();
        self.requests
            .send(Request::Send {
                to,
                message,
                outcome,
            })
            .expect("the task of the peer runs");
        result.await.expect("the task of the peer replies")
    }

    /// The network gives the peer `frame` from the peer `from`. Returns when the driver performed
    /// the outputs of the frame.
    pub async fn receive(&self, from: Address, frame: Frame) {
        handle(&self.requests, Input::Receive { from, frame }).await;
    }
}

/// Gives `input` to the task of a peer, and waits until the task performed its outputs.
async fn handle(requests: &mpsc::UnboundedSender<Request>, input: Input) {
    let (handled, result) = oneshot::channel();
    requests
        .send(Request::Other { input, handled })
        .expect("the task of the peer runs");
    result.await.expect("the task of the peer replies");
}

/// A send that waits for its outcome.
struct Waiting {
    message: Message,
    outcome: oneshot::Sender<Result<(), SendError>>,
}

/// The task of one peer.
struct Task<State> {
    address: Address,
    handle: HandleFn<State>,
    state: State,
    outputs: Outputs,
    fire: mpsc::WeakUnboundedSender<Request>,
    /// The sends that the peer took, and that wait for their outcome.
    waiting: Vec<Waiting>,
}

impl<State> Task<State> {
    async fn run(mut self, mut requests: mpsc::UnboundedReceiver<Request>) {
        while let Some(request) = requests.recv().await {
            match request {
                Request::Send {
                    to,
                    message,
                    outcome,
                } => self.send(to, message, outcome),
                Request::Other { input, handled } => {
                    self.take(&input);
                    let _ = handled.send(());
                }
            }
        }
        self.outputs.timer.stop();
    }

    /// Gives a send to the peer and performs its outputs. When the peer rejects the send, the
    /// caller gets `Busy` at once. Otherwise, the send waits for its outcome.
    fn send(
        &mut self,
        to: Address,
        message: Message,
        outcome: oneshot::Sender<Result<(), SendError>>,
    ) {
        let outputs = self.step(&Input::Send { to, message });
        let rejected = outputs.contains(&Output::Rejected(message));
        for output in outputs {
            self.perform(output);
        }
        if rejected {
            let _ = outcome.send(Err(SendError::Busy));
        } else {
            self.waiting.push(Waiting { message, outcome });
        }
    }

    /// Gives `input` to the peer and performs its outputs.
    fn take(&mut self, input: &Input) {
        for output in self.step(input) {
            self.perform(output);
        }
    }

    /// Runs the handle function of the peer, and keeps the next state.
    fn step(&mut self, input: &Input) -> Vec<Output> {
        let (next, outputs) = (self.handle)(&self.state, input);
        self.state = next;
        outputs
    }

    /// Performs one output.
    fn perform(&mut self, output: Output) {
        let address = self.address;
        match output {
            Output::SendFrame { to, frame } => {
                let _ = self.outputs.network.send(Outgoing {
                    from: address,
                    to,
                    frame,
                });
            }
            Output::StartTimer => self.outputs.timer.start(Fire {
                requests: self.fire.clone(),
            }),
            Output::StopTimer => self.outputs.timer.stop(),
            Output::Deliver(message) => {
                let _ = self.outputs.app.send(AppEvent::Delivered {
                    at: address,
                    message,
                });
            }
            Output::Acknowledged(message) => self.resolve(message, Ok(())),
            Output::GiveUp(message) => self.resolve(message, Err(SendError::GaveUp)),
            // The send that the peer rejects gets `Busy` in `Task::send`.
            Output::Rejected(_) => {}
        }
    }

    /// Gives `result` to the first send of `message` that waits for its outcome.
    fn resolve(&mut self, message: Message, result: Result<(), SendError>) {
        if let Some(index) = self.waiting.iter().position(|send| send.message == message) {
            let _ = self.waiting.remove(index).outcome.send(result);
        }
    }
}
