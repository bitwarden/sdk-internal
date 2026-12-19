//! Two peer tasks connected by channels, and what a test holds of each.

use tokio::sync::{mpsc, oneshot};

use crate::actor_spike::{
    client::peer_task::{PeerTask, PeerTaskInput},
    traits::crypto_provider::{CryptoProvider, Message, SendResult},
};

/// What a test holds of one running peer task.
pub(crate) struct PeerHandle<T> {
    pub(crate) inputs: mpsc::UnboundedSender<PeerTaskInput<T>>,
    delivered: mpsc::UnboundedReceiver<Message>,
}

impl<T> PeerHandle<T> {
    pub(crate) async fn send(&self, payload: &[u8]) -> SendResult {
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

    pub(crate) async fn next_delivered(&mut self) -> Vec<u8> {
        self.delivered
            .recv()
            .await
            .expect("the peer task runs")
            .payload
    }
}

/// Starts one peer task. Returns its handle and the receiving end of its wire.
fn spawn_peer<Crypto>(
    crypto: Crypto,
) -> (PeerHandle<Crypto::Timer>, mpsc::UnboundedReceiver<Message>)
where
    Crypto: CryptoProvider + Send + 'static,
    Crypto::WriteTag: Send,
    Crypto::Timer: Send + 'static,
{
    let (inputs, inputs_receiver) = mpsc::unbounded_channel();
    let (wire, wire_receiver) = mpsc::unbounded_channel();
    let (delivered_sender, delivered) = mpsc::unbounded_channel();
    let task = PeerTask::new(crypto, inputs.clone(), wire, delivered_sender);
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
pub(crate) fn connected_pair<Crypto>(
    new_provider: fn() -> Crypto,
) -> (PeerHandle<Crypto::Timer>, PeerHandle<Crypto::Timer>)
where
    Crypto: CryptoProvider + Send + 'static,
    Crypto::WriteTag: Send,
    Crypto::Timer: Send + 'static,
{
    let (a, a_wire) = spawn_peer(new_provider());
    let (b, b_wire) = spawn_peer(new_provider());
    connect(a_wire, b.inputs.clone());
    connect(b_wire, a.inputs.clone());
    (a, b)
}
