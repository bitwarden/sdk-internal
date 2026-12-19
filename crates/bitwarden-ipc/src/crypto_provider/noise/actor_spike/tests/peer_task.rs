//! Two peer tasks with the real crypto, connected by channels.

use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use super::super::peer_task::{PeerTask, PeerTaskInput, SendResult};

/// What a test holds of one running peer task.
struct PeerHandle {
    inputs: mpsc::UnboundedSender<PeerTaskInput>,
    delivered: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl PeerHandle {
    async fn send(&self, plaintext: &[u8]) -> SendResult {
        let (result, result_receiver) = oneshot::channel();
        self.inputs
            .send(PeerTaskInput::Send {
                plaintext: plaintext.to_vec(),
                result,
            })
            .expect("the peer task runs");
        result_receiver
            .await
            .expect("the peer task completes the send")
    }

    async fn next_delivered(&mut self) -> Vec<u8> {
        self.delivered.recv().await.expect("the peer task runs")
    }
}

/// Starts one peer task. Returns its handle and the receiving end of its wire.
fn spawn_peer() -> (PeerHandle, mpsc::UnboundedReceiver<Vec<u8>>) {
    let (inputs, inputs_receiver) = mpsc::unbounded_channel();
    let (wire, wire_receiver) = mpsc::unbounded_channel();
    let (delivered_sender, delivered) = mpsc::unbounded_channel();
    let task = PeerTask::new(
        inputs.clone(),
        wire,
        delivered_sender,
        Duration::from_secs(1),
    );
    tokio::spawn(task.run(inputs_receiver));
    (PeerHandle { inputs, delivered }, wire_receiver)
}

/// Forwards everything written on `wire` to the other peer's inputs.
fn connect(
    mut wire: mpsc::UnboundedReceiver<Vec<u8>>,
    other_peer: mpsc::UnboundedSender<PeerTaskInput>,
) {
    tokio::spawn(async move {
        while let Some(bytes) = wire.recv().await {
            let _ = other_peer.send(PeerTaskInput::Received(bytes));
        }
    });
}

/// Two peer tasks whose wires are connected to each other.
fn connected_pair() -> (PeerHandle, PeerHandle) {
    let (a, a_wire) = spawn_peer();
    let (b, b_wire) = spawn_peer();
    connect(a_wire, b.inputs.clone());
    connect(b_wire, a.inputs.clone());
    (a, b)
}

#[tokio::test]
async fn peer_tasks_deliver_both_ways() {
    let (mut a, mut b) = connected_pair();
    a.send(b"ping").await.expect("ping sent");
    assert_eq!(b.next_delivered().await, b"ping");
    b.send(b"pong").await.expect("pong sent");
    assert_eq!(a.next_delivered().await, b"pong");
}

#[tokio::test]
async fn peer_tasks_deliver_first_sends_made_at_the_same_time() {
    let (mut a, mut b) = connected_pair();
    let (a_result, b_result) = tokio::join!(a.send(b"from a"), b.send(b"from b"));
    a_result.expect("a sent");
    b_result.expect("b sent");
    assert_eq!(b.next_delivered().await, b"from a");
    assert_eq!(a.next_delivered().await, b"from b");
}
