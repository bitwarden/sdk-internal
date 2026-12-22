//! The driver: the async layer around a peer. Each peer runs in its own task. The task takes the
//! inputs of the peer from a channel, calls the handle function of `peer.rs`, and performs
//! the outputs: it sends frames to the network, starts and stops the retry timer, and tells the
//! app.
//!
//! In a real crate, this file is production code, like `peer.rs`. The one exception is
//! `PlantedBug`, which a test uses to show that replay finds a bug in the driver.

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
pub type HandleFn<State> = fn(&State, &Input) -> Option<(State, Vec<Output>)>;

/// A frame that a peer sends, with the address of the sender and of the receiver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub from: Address,
    pub to: Address,
    pub frame: Frame,
}

/// What a peer tells the app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppEvent {
    /// The peer `at` got `message`.
    Delivered { at: Address, message: Message },
    /// The peer `at` stopped sending `message`, because no acknowledgement came.
    GaveUp { at: Address, message: Message },
}

/// The app asked a peer to send while the peer still waits for an acknowledgement.
#[derive(Debug, PartialEq, Eq)]
pub struct Busy;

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

/// A bug that a test can plant in the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlantedBug {
    /// The driver drops the second frame that the network gives it.
    DropSecondFrame,
}

/// One input for the peer, and the channel that tells the caller the result.
struct Request {
    input: Input,
    handled: oneshot::Sender<Handled>,
}

/// The result of one input.
enum Handled {
    /// The peer took the input, and the driver performed its outputs.
    Taken,
    /// The peer cannot take the input in its state.
    Refused,
}

/// Fires the retry timer of one peer: it gives the peer a timeout.
pub struct Fire {
    requests: mpsc::WeakUnboundedSender<Request>,
}

impl Fire {
    /// Gives the peer a timeout. Returns when the driver performed the outputs of the timeout.
    pub async fn fire(self) {
        if let Some(requests) = self.requests.upgrade() {
            let _ = handle(&requests, Input::Timeout).await;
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
        Self::spawn(address, handle, initial, outputs, None)
    }

    /// Starts the peer like [`start`](PeerDriver::start), with `bug` in the driver.
    pub fn start_with_bug<State: Send + 'static>(
        address: Address,
        handle: HandleFn<State>,
        initial: State,
        outputs: Outputs,
        bug: PlantedBug,
    ) -> PeerDriver {
        Self::spawn(address, handle, initial, outputs, Some(bug))
    }

    fn spawn<State: Send + 'static>(
        address: Address,
        handle: HandleFn<State>,
        initial: State,
        outputs: Outputs,
        bug: Option<PlantedBug>,
    ) -> PeerDriver {
        let (requests, receiver) = mpsc::unbounded_channel();
        let task = Task {
            address,
            handle,
            state: initial,
            outputs,
            fire: requests.downgrade(),
            bug,
            frames_received: 0,
        };
        tokio::spawn(task.run(receiver));
        PeerDriver { requests }
    }

    /// The app asks the peer to send `message` to the peer `to`. Returns when the peer sent the
    /// first frame.
    pub async fn send(&self, to: Address, message: Message) -> Result<(), Busy> {
        match handle(&self.requests, Input::Send { to, message }).await {
            Handled::Taken => Ok(()),
            Handled::Refused => Err(Busy),
        }
    }

    /// The network gives the peer `frame` from the peer `from`. Returns when the driver performed
    /// the outputs of the frame.
    pub async fn receive(&self, from: Address, frame: Frame) {
        let _ = handle(&self.requests, Input::Receive { from, frame }).await;
    }
}

/// Gives `input` to the task of a peer, and waits for the result.
async fn handle(requests: &mpsc::UnboundedSender<Request>, input: Input) -> Handled {
    let (handled, result) = oneshot::channel();
    requests
        .send(Request { input, handled })
        .expect("the task of the peer runs");
    result.await.expect("the task of the peer replies")
}

/// The task of one peer.
struct Task<State> {
    address: Address,
    handle: HandleFn<State>,
    state: State,
    outputs: Outputs,
    fire: mpsc::WeakUnboundedSender<Request>,
    bug: Option<PlantedBug>,
    frames_received: usize,
}

impl<State> Task<State> {
    async fn run(mut self, mut requests: mpsc::UnboundedReceiver<Request>) {
        while let Some(Request { input, handled }) = requests.recv().await {
            let _ = handled.send(self.take(&input));
        }
        self.outputs.timer.stop();
    }

    fn take(&mut self, input: &Input) -> Handled {
        if let Input::Receive { .. } = input {
            self.frames_received += 1;
            if self.bug == Some(PlantedBug::DropSecondFrame) && self.frames_received == 2 {
                return Handled::Taken;
            }
        }
        let Some((next, outputs)) = (self.handle)(&self.state, input) else {
            return Handled::Refused;
        };
        self.state = next;
        for output in outputs {
            self.perform(output);
        }
        Handled::Taken
    }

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
            Output::GiveUp(message) => {
                let _ = self.outputs.app.send(AppEvent::GaveUp {
                    at: address,
                    message,
                });
            }
        }
    }
}
