//! A thin async shell: one task per peer drives [`step`] with the real crypto. Inputs arrive on
//! one mpsc channel; the task applies them one at a time and performs the effects.

use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

use tokio::sync::{mpsc, oneshot};

use super::{
    crypto::{SnowCrypto, from_wire, to_wire},
    step::{Effect, Event, PeerState, SendError, SendId, step},
};
use crate::crypto_provider::noise::crypto_provider::Frame as WireFrame;

pub(crate) enum Input {
    /// A send from the app, with the channel for its result.
    Send(Vec<u8>, oneshot::Sender<Result<(), SendError>>),
    /// CBOR bytes from the peer.
    Wire(Vec<u8>),
    /// A timer armed with this generation fired.
    Timer { generation: u64, epoch: u8 },
}

/// Runs one peer until `inputs` closes. `wire` stands in for the backend: a send on an unbounded
/// channel completes at once, in order.
pub(crate) async fn run(
    mut inputs: mpsc::UnboundedReceiver<Input>,
    inputs_tx: mpsc::UnboundedSender<Input>,
    wire: mpsc::UnboundedSender<Vec<u8>>,
    deliver: mpsc::UnboundedSender<Vec<u8>>,
    handshake_timeout: Duration,
) {
    let mut state = PeerState::<SnowCrypto>::default();
    let mut callers: HashMap<SendId, oneshot::Sender<Result<(), SendError>>> = HashMap::new();
    let mut next_id: SendId = 0;
    // Only the timer armed last may fire; a cancelled or replaced timer has an old generation.
    let mut timer_generation: u64 = 0;

    while let Some(input) = inputs.recv().await {
        let first = match input {
            Input::Send(plain, result) => {
                let id = next_id;
                next_id = next_id.wrapping_add(1);
                callers.insert(id, result);
                Event::Send { id, plain }
            }
            Input::Wire(bytes) => match WireFrame::from_cbor(&bytes) {
                Ok(frame) => Event::Frame(from_wire(frame)),
                Err(()) => continue,
            },
            Input::Timer { generation, epoch } if generation == timer_generation => {
                Event::TimerFired(epoch)
            }
            Input::Timer { .. } => continue,
        };

        // Write results feed back before the next input, so a step never sees a later input
        // before the result of a write it asked for.
        let mut events = VecDeque::from([first]);
        while let Some(event) = events.pop_front() {
            for effect in step(&mut SnowCrypto, &mut state, event) {
                match effect {
                    Effect::Write { frame, tag } => {
                        let ok = wire.send(to_wire(frame).to_cbor()).is_ok();
                        events.push_back(Event::WriteDone { tag, ok });
                    }
                    Effect::Deliver(plain) => {
                        let _ = deliver.send(plain);
                    }
                    Effect::Return { id, result } => {
                        if let Some(caller) = callers.remove(&id) {
                            let _ = caller.send(result);
                        }
                    }
                    Effect::SetTimer(epoch) => {
                        timer_generation += 1;
                        let generation = timer_generation;
                        let tx = inputs_tx.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(handshake_timeout).await;
                            let _ = tx.send(Input::Timer { generation, epoch });
                        });
                    }
                    Effect::CancelTimer => timer_generation += 1,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Handle {
        inputs: mpsc::UnboundedSender<Input>,
        delivered: mpsc::UnboundedReceiver<Vec<u8>>,
    }

    impl Handle {
        async fn send(&self, plain: &[u8]) -> Result<(), SendError> {
            let (tx, rx) = oneshot::channel();
            self.inputs
                .send(Input::Send(plain.to_vec(), tx))
                .expect("peer runs");
            rx.await.expect("peer returns a result")
        }
    }

    /// Forwards one peer's wire to the other peer's inputs.
    fn connect(mut wire: mpsc::UnboundedReceiver<Vec<u8>>, to: mpsc::UnboundedSender<Input>) {
        tokio::spawn(async move {
            while let Some(bytes) = wire.recv().await {
                let _ = to.send(Input::Wire(bytes));
            }
        });
    }

    /// Two peers, each one task, wired to each other.
    fn pair() -> (Handle, Handle) {
        let (a_in, a_rx) = mpsc::unbounded_channel();
        let (b_in, b_rx) = mpsc::unbounded_channel();
        let (a_wire, a_wire_rx) = mpsc::unbounded_channel();
        let (b_wire, b_wire_rx) = mpsc::unbounded_channel();
        let (a_dlv, a_delivered) = mpsc::unbounded_channel();
        let (b_dlv, b_delivered) = mpsc::unbounded_channel();
        let timeout = Duration::from_secs(1);
        tokio::spawn(run(a_rx, a_in.clone(), a_wire, a_dlv, timeout));
        tokio::spawn(run(b_rx, b_in.clone(), b_wire, b_dlv, timeout));
        connect(a_wire_rx, b_in.clone());
        connect(b_wire_rx, a_in.clone());
        (
            Handle {
                inputs: a_in,
                delivered: a_delivered,
            },
            Handle {
                inputs: b_in,
                delivered: b_delivered,
            },
        )
    }

    #[tokio::test]
    async fn round_trip() {
        let (mut a, mut b) = pair();
        a.send(b"ping").await.expect("ping sent");
        assert_eq!(b.delivered.recv().await.unwrap(), b"ping");
        b.send(b"pong").await.expect("pong sent");
        assert_eq!(a.delivered.recv().await.unwrap(), b"pong");
    }

    #[tokio::test]
    async fn concurrent_first_sends() {
        let (mut a, mut b) = pair();
        let (ra, rb) = tokio::join!(a.send(b"from a"), b.send(b"from b"));
        ra.expect("a sent");
        rb.expect("b sent");
        assert_eq!(b.delivered.recv().await.unwrap(), b"from a");
        assert_eq!(a.delivered.recv().await.unwrap(), b"from b");
    }
}
