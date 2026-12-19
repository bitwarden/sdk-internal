//! Two peer tasks connected by channels. Each test body is generic over the session protocol and
//! runs once with the Noise session and once with the plaintext session: the per-peer task is the
//! same code for both.

use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use super::super::{
    noise_crypto::SnowCrypto,
    peer_task::{PeerTask, PeerTaskInput},
    plaintext_session::PlaintextSession,
    session::PeerSession,
    session_protocol::{Message, SendResult, SessionProtocol},
};

/// What a test holds of one running peer task.
struct PeerHandle<T> {
    inputs: mpsc::UnboundedSender<PeerTaskInput<T>>,
    delivered: mpsc::UnboundedReceiver<Message>,
}

impl<T> PeerHandle<T> {
    async fn send(&self, payload: &[u8]) -> SendResult {
        let (result, result_receiver) = oneshot::channel();
        self.inputs
            .send(PeerTaskInput::Send {
                message: Message::new(payload.to_vec(), None),
                result,
            })
            .unwrap_or_else(|_| panic!("the peer task runs"));
        result_receiver
            .await
            .expect("the peer task completes the send")
    }

    async fn next_delivered(&mut self) -> Vec<u8> {
        self.delivered
            .recv()
            .await
            .expect("the peer task runs")
            .payload
    }
}

/// Starts one peer task. Returns its handle and the receiving end of its wire.
fn spawn_peer<P>(session: P) -> (PeerHandle<P::TimerTag>, mpsc::UnboundedReceiver<Message>)
where
    P: SessionProtocol + Send + 'static,
    P::WriteTag: Send,
    P::TimerTag: Send + 'static,
{
    let (inputs, inputs_receiver) = mpsc::unbounded_channel();
    let (wire, wire_receiver) = mpsc::unbounded_channel();
    let (delivered_sender, delivered) = mpsc::unbounded_channel();
    let task = PeerTask::new(
        session,
        inputs.clone(),
        wire,
        delivered_sender,
        Duration::from_secs(1),
    );
    tokio::spawn(task.run(inputs_receiver));
    (PeerHandle { inputs, delivered }, wire_receiver)
}

/// Forwards everything written on `wire` to the other peer's inputs.
fn connect<T: Send + 'static>(
    mut wire: mpsc::UnboundedReceiver<Message>,
    other_peer: mpsc::UnboundedSender<PeerTaskInput<T>>,
) {
    tokio::spawn(async move {
        while let Some(frame) = wire.recv().await {
            let _ = other_peer.send(PeerTaskInput::Received(frame));
        }
    });
}

/// Two peer tasks whose wires are connected to each other.
fn connected_pair<P>(new_session: fn() -> P) -> (PeerHandle<P::TimerTag>, PeerHandle<P::TimerTag>)
where
    P: SessionProtocol + Send + 'static,
    P::WriteTag: Send,
    P::TimerTag: Send + 'static,
{
    let (a, a_wire) = spawn_peer(new_session());
    let (b, b_wire) = spawn_peer(new_session());
    connect(a_wire, b.inputs.clone());
    connect(b_wire, a.inputs.clone());
    (a, b)
}

fn noise() -> PeerSession<SnowCrypto> {
    PeerSession::new(SnowCrypto)
}

fn plaintext() -> PlaintextSession {
    PlaintextSession
}

async fn deliver_both_ways<P>(new_session: fn() -> P)
where
    P: SessionProtocol + Send + 'static,
    P::WriteTag: Send,
    P::TimerTag: Send + 'static,
{
    let (mut a, mut b) = connected_pair(new_session);
    a.send(b"ping").await.expect("ping sent");
    assert_eq!(b.next_delivered().await, b"ping");
    b.send(b"pong").await.expect("pong sent");
    assert_eq!(a.next_delivered().await, b"pong");
}

async fn deliver_first_sends_made_at_the_same_time<P>(new_session: fn() -> P)
where
    P: SessionProtocol + Send + 'static,
    P::WriteTag: Send,
    P::TimerTag: Send + 'static,
{
    let (mut a, mut b) = connected_pair(new_session);
    let (a_result, b_result) = tokio::join!(a.send(b"from a"), b.send(b"from b"));
    a_result.expect("a sent");
    b_result.expect("b sent");
    assert_eq!(b.next_delivered().await, b"from a");
    assert_eq!(a.next_delivered().await, b"from b");
}

#[tokio::test]
async fn noise_peer_tasks_deliver_both_ways() {
    deliver_both_ways(noise).await;
}

#[tokio::test]
async fn plaintext_peer_tasks_deliver_both_ways() {
    deliver_both_ways(plaintext).await;
}

#[tokio::test]
async fn noise_peer_tasks_deliver_first_sends_made_at_the_same_time() {
    deliver_first_sends_made_at_the_same_time(noise).await;
}

#[tokio::test]
async fn plaintext_peer_tasks_deliver_first_sends_made_at_the_same_time() {
    deliver_first_sends_made_at_the_same_time(plaintext).await;
}
