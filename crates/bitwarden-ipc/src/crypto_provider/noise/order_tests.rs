//! Exact-order tests of the Noise session lifecycle between two clients.
//!
//! Every frame waits in the receiver's inbox until the test pumps it, so each test pins one
//! interleaving of handshakes, transport frames, reloads, and invalidations.

use std::collections::HashMap;

use Side::{A, B};
use tokio::task::JoinHandle;

use crate::{
    IpcClientImpl, SendError,
    crypto_provider::noise::crypto_provider::{
        Frame, NoiseCryptoProvider, NoiseCryptoProviderState, SessionsProbe,
    },
    ipc_client::IpcClientSubscription,
    ipc_client_trait::IpcClient,
    message::OutgoingMessage,
    traits::{InMemorySessionRepository, PumpedBackend, PumpedNetwork, Side},
};

type Client = IpcClientImpl<
    NoiseCryptoProvider,
    PumpedBackend,
    InMemorySessionRepository<NoiseCryptoProviderState>,
>;

/// One side's client, its sessions, and everything it delivered to subscribers.
struct Peer {
    side: Side,
    client: Client,
    sessions: SessionsProbe,
    inbox: IpcClientSubscription,
}

impl Peer {
    async fn start(side: Side, backend: PumpedBackend) -> Self {
        let provider = NoiseCryptoProvider::new();
        let sessions = provider.probe();
        let client = IpcClientImpl::new(
            provider,
            backend,
            InMemorySessionRepository::new(HashMap::new()),
        );
        client.start(None).await.unwrap();
        let inbox = client.subscribe(None).await.unwrap();

        Peer {
            side,
            client,
            sessions,
            inbox,
        }
    }

    /// Sends `payload` to the peer in the background. Completes once the handshake, if any, is
    /// pumped through.
    fn send(&self, payload: u8) -> JoinHandle<Result<(), SendError>> {
        let client = self.client.clone();
        let destination = peer(self.side).endpoint();
        tokio::spawn(async move {
            client
                .send(OutgoingMessage {
                    payload: vec![payload],
                    destination,
                    topic: None,
                })
                .await
        })
    }

    /// Wipes every session, as a process reload does.
    fn reload(&self) {
        self.sessions.clear();
    }

    fn has_session(&self) -> bool {
        self.sessions.has_session(&peer(self.side).endpoint())
    }

    /// Returns the payloads delivered to subscribers since the last call.
    fn delivered(&mut self) -> Vec<u8> {
        let mut payloads = Vec::new();
        while let Ok(message) = self.inbox.receiver.try_recv() {
            payloads.extend(message.payload);
        }
        payloads
    }
}

fn peer(side: Side) -> Side {
    match side {
        A => B,
        B => A,
    }
}

/// Names the Noise frame a pumped message carries, e.g. "HandshakeStart".
fn frame(message: &OutgoingMessage) -> &'static str {
    match Frame::from_cbor(&message.payload) {
        Ok(Frame::HandshakeStart(_)) => "HandshakeStart",
        Ok(Frame::HandshakeFinish(_)) => "HandshakeFinish",
        Ok(Frame::TransportFrame(_)) => "TransportFrame",
        Ok(Frame::CryptoInvalidated) => "CryptoInvalidated",
        Err(()) => "malformed",
    }
}

/// Pumps one message to each side in `order` and asserts the frame each one carried.
async fn pump(net: &PumpedNetwork, order: &[(Side, &str)]) {
    for (step, (to, expected)) in order.iter().enumerate() {
        let message = net.pump(*to).await;
        assert_eq!(
            frame(&message),
            *expected,
            "step {step}: frame pumped to {to:?}"
        );
    }
}

async fn assert_idle(net: &PumpedNetwork) {
    assert_eq!(net.queued(A).await, 0, "frames left for A");
    assert_eq!(net.queued(B).await, 0, "frames left for B");
}

async fn setup() -> (PumpedNetwork, Peer, Peer) {
    let (net, backend_a, backend_b) = PumpedNetwork::new();
    let a = Peer::start(A, backend_a).await;
    let b = Peer::start(B, backend_b).await;
    (net, a, b)
}

/// Runs a first send from `from`, which handshakes, and asserts it arrives.
async fn establish(net: &PumpedNetwork, from: &mut Peer, to: &mut Peer, payload: u8) {
    let send = from.send(payload);
    pump(
        net,
        &[
            (to.side, "HandshakeStart"),
            (from.side, "HandshakeFinish"),
            (to.side, "TransportFrame"),
        ],
    )
    .await;
    send.await.unwrap().unwrap();

    assert_eq!(to.delivered(), vec![payload]);
    assert_idle(net).await;
}

/// Sends from `from` over the existing session and asserts it arrives.
async fn exchange(net: &PumpedNetwork, from: &mut Peer, to: &mut Peer, payload: u8) {
    let send = from.send(payload);
    pump(net, &[(to.side, "TransportFrame")]).await;
    send.await.unwrap().unwrap();

    assert_eq!(to.delivered(), vec![payload]);
    assert_idle(net).await;
}

#[tokio::test(start_paused = true)]
async fn first_send_handshakes() {
    let (net, mut a, mut b) = setup().await;

    establish(&net, &mut a, &mut b, 1).await;
    exchange(&net, &mut a, &mut b, 2).await;
    exchange(&net, &mut b, &mut a, 3).await;
}

/// The reloaded side handshakes on its next send. The peer replaces its session with the
/// incoming one, and nothing is lost.
#[tokio::test(start_paused = true)]
async fn reloaded_side_sends_first() {
    let (net, mut a, mut b) = setup().await;
    establish(&net, &mut a, &mut b, 1).await;

    b.reload();
    establish(&net, &mut b, &mut a, 2).await;
    exchange(&net, &mut a, &mut b, 3).await;
}

/// The peer of a reloaded side sends first. Its frame is lost, both sides end up without a
/// session, and the next send handshakes.
#[tokio::test(start_paused = true)]
async fn peer_of_reloaded_sends() {
    let (net, mut a, mut b) = setup().await;
    establish(&net, &mut a, &mut b, 1).await;

    b.reload();
    let lost = a.send(2);
    pump(&net, &[(B, "TransportFrame"), (A, "CryptoInvalidated")]).await;

    // The send reports success although B dropped the frame.
    lost.await.unwrap().unwrap();
    assert_eq!(b.delivered(), Vec::<u8>::new());
    assert!(!a.has_session());
    assert!(!b.has_session());
    assert_idle(&net).await;

    establish(&net, &mut a, &mut b, 3).await;
}

/// B's frame on the old session reaches A during A's handshake. A drops it; the handshake
/// completes.
#[tokio::test(start_paused = true)]
async fn stale_frame_dropped() {
    let (net, mut a, mut b) = setup().await;
    establish(&net, &mut a, &mut b, 1).await;

    let stale = b.send(2);
    stale.await.unwrap().unwrap();

    a.reload();
    let fresh = a.send(3);
    pump(
        &net,
        &[
            // B replaces its session with A's.
            (B, "HandshakeStart"),
            // The stale frame goes to A's pending handshake, which drops it.
            (A, "TransportFrame"),
            (A, "HandshakeFinish"),
            (B, "TransportFrame"),
        ],
    )
    .await;
    fresh.await.unwrap().unwrap();

    assert_eq!(
        a.delivered(),
        Vec::<u8>::new(),
        "stale frame must be dropped"
    );
    assert_eq!(b.delivered(), vec![3]);
    assert_idle(&net).await;

    exchange(&net, &mut b, &mut a, 4).await;
}

/// Both sides handshake at once. Each side receives the peer's HandshakeStart while its own
/// handshake is pending, aborts it, wipes its session, and replies with CryptoInvalidated. Both
/// sends fail, and the next send handshakes from a clean state.
#[tokio::test(start_paused = true)]
async fn collision_aborts_both() {
    let (net, mut a, mut b) = setup().await;

    let send_a = a.send(1);
    let send_b = b.send(2);
    pump(
        &net,
        &[
            (B, "HandshakeStart"),
            (A, "HandshakeStart"),
            (A, "CryptoInvalidated"),
            (B, "CryptoInvalidated"),
        ],
    )
    .await;

    // Both handshakes aborted on the collision, well before the handshake timeout.
    assert!(send_a.is_finished() && send_b.is_finished());
    assert!(send_a.await.unwrap().is_err());
    assert!(send_b.await.unwrap().is_err());

    assert_eq!(a.delivered(), Vec::<u8>::new());
    assert_eq!(b.delivered(), Vec::<u8>::new());
    assert!(!a.has_session());
    assert!(!b.has_session());
    assert_idle(&net).await;

    establish(&net, &mut a, &mut b, 3).await;
}

/// A HandshakeStart arrives while a send on the old session waits in the transport. A applies
/// it only after the send returns, so the old-key frame reaches B first. B is handshaking and
/// drops it as stale; the new session is kept.
#[tokio::test(start_paused = true)]
async fn start_during_send() {
    let (net, mut a, mut b) = setup().await;
    establish(&net, &mut a, &mut b, 1).await;

    b.reload();
    let hold = net.hold_next_send(A);
    let send_a = a.send(2);
    let send_b = b.send(3);
    pump(&net, &[(A, "HandshakeStart")]).await;

    drop(hold);
    pump(
        &net,
        &[
            (B, "TransportFrame"),
            (B, "HandshakeFinish"),
            (A, "TransportFrame"),
        ],
    )
    .await;
    send_a.await.unwrap().unwrap();
    send_b.await.unwrap().unwrap();

    assert_eq!(a.delivered(), vec![3], "new session must be used");
    assert_eq!(b.delivered(), Vec::<u8>::new(), "old-key frame is dropped");
    assert!(a.has_session());
    assert!(b.has_session());
    assert_idle(&net).await;

    exchange(&net, &mut a, &mut b, 4).await;
}

/// A HandshakeFinish that never arrives fails the send after the handshake timeout. When it
/// arrives late, the initiator answers CryptoInvalidated and both sides reset.
#[tokio::test(start_paused = true)]
async fn lost_finish_times_out() {
    let (net, mut a, mut b) = setup().await;

    let send = a.send(1);
    pump(&net, &[(B, "HandshakeStart")]).await;
    assert_eq!(net.queued(A).await, 1);

    // Drop the Finish: let A's handshake time out without delivering it.
    assert!(send.await.unwrap().is_err());
    assert!(!a.has_session());
    assert!(b.has_session());

    // The stale Finish reaches A outside a handshake. A invalidates B's session.
    pump(&net, &[(A, "HandshakeFinish"), (B, "CryptoInvalidated")]).await;
    assert!(!a.has_session());
    assert!(!b.has_session());

    establish(&net, &mut a, &mut b, 2).await;
}

/// B answers each of A's frames on a dead session with CryptoInvalidated. The second one
/// reaches A during A's new handshake and does not abort it.
#[tokio::test(start_paused = true)]
async fn stale_invalidated_ignored() {
    let (net, mut a, mut b) = setup().await;
    establish(&net, &mut a, &mut b, 1).await;

    // B reloads. A sends twice on the dead session; B answers each with CryptoInvalidated.
    b.reload();
    a.send(2).await.unwrap().unwrap();
    a.send(3).await.unwrap().unwrap();
    pump(&net, &[(B, "TransportFrame"), (B, "TransportFrame")]).await;
    assert_eq!(
        net.queued(A).await,
        2,
        "trigger: two CryptoInvalidated queued"
    );
    pump(&net, &[(A, "CryptoInvalidated")]).await;
    assert!(!a.has_session());

    // A handshakes; the second, stale CryptoInvalidated arrives while it is pending.
    let fresh = a.send(4);
    pump(
        &net,
        &[
            (A, "CryptoInvalidated"),
            (B, "HandshakeStart"),
            (A, "HandshakeFinish"),
        ],
    )
    .await;

    let result = fresh.await.unwrap();
    assert!(
        result.is_ok(),
        "stale CryptoInvalidated must not abort the handshake: {result:?}"
    );
    pump(&net, &[(B, "TransportFrame")]).await;
    assert_eq!(b.delivered(), vec![4]);
}

/// A send queued while A answers B's HandshakeStart goes out after the HandshakeFinish. B is
/// still handshaking until the Finish arrives, so an earlier frame would be dropped.
#[tokio::test(start_paused = true)]
async fn finish_before_queued_send() {
    let (net, mut a, mut b) = setup().await;

    let hold = net.hold_next_send(A);
    let send_b = b.send(1);
    pump(&net, &[(A, "HandshakeStart")]).await;
    let send_a = a.send(2);
    net.queued(B).await;

    drop(hold);
    pump(
        &net,
        &[
            (B, "HandshakeFinish"),
            (A, "TransportFrame"),
            (B, "TransportFrame"),
        ],
    )
    .await;
    send_a.await.unwrap().unwrap();
    send_b.await.unwrap().unwrap();

    assert_eq!(a.delivered(), vec![1]);
    assert_eq!(b.delivered(), vec![2]);
    assert_idle(&net).await;
}

/// A HandshakeFinish from a timed-out handshake arrives during the next one. It is ignored, and
/// the next handshake completes.
#[tokio::test(start_paused = true)]
async fn stale_finish_ignored() {
    let (net, a, mut b) = setup().await;

    let send = a.send(1);
    pump(&net, &[(B, "HandshakeStart")]).await;
    assert!(send.await.unwrap().is_err(), "trigger: handshake timed out");

    let send = a.send(2);
    pump(
        &net,
        &[
            (A, "HandshakeFinish"),
            (B, "HandshakeStart"),
            (A, "HandshakeFinish"),
            (B, "TransportFrame"),
        ],
    )
    .await;
    send.await.unwrap().unwrap();

    assert_eq!(b.delivered(), vec![2]);
    assert_idle(&net).await;
}

/// The send that started a handshake is cancelled. A send waiting on that handshake starts its
/// own instead of failing. The cancelled handshake's Finish is answered with CryptoInvalidated.
#[tokio::test(start_paused = true)]
async fn joiner_retries_cancelled() {
    let (net, a, mut b) = setup().await;

    let first = a.send(1);
    let second = a.send(2);
    assert_eq!(net.queued(B).await, 1, "trigger: one handshake pending");
    first.abort();

    pump(
        &net,
        &[
            (B, "HandshakeStart"),
            (A, "HandshakeFinish"),
            (B, "CryptoInvalidated"),
            (B, "HandshakeStart"),
            (A, "HandshakeFinish"),
            (B, "TransportFrame"),
        ],
    )
    .await;
    second.await.unwrap().unwrap();

    assert_eq!(b.delivered(), vec![2]);
    assert_idle(&net).await;
}

/// A collision's CryptoInvalidated precedes the HandshakeStart of a send that waited on the
/// collided handshake, so the peer keeps the session that send establishes.
#[tokio::test(start_paused = true)]
async fn collision_reply_precedes_retry() {
    let (net, a, mut b) = setup().await;

    let first = a.send(1);
    let second = a.send(2);
    let send_b = b.send(3);
    assert_eq!(net.queued(B).await, 1, "trigger: one A handshake pending");
    assert_eq!(net.queued(A).await, 1, "trigger: one B handshake pending");

    // A's collision reply waits in the transport.
    let hold = net.hold_next_send(A);
    pump(&net, &[(A, "HandshakeStart")]).await;
    drop(hold);
    assert!(first.await.unwrap().is_err(), "trigger: collision");

    // Deliver every frame in send order, B first, until both sides idle.
    while net.queued(A).await + net.queued(B).await > 0 {
        let to = if net.queued(B).await > 0 { B } else { A };
        net.pump(to).await;
    }
    let _ = send_b.await;
    let second = second.await.unwrap();

    assert!(second.is_ok(), "second send: {second:?}");
    assert_eq!(b.delivered(), vec![2], "second payload must arrive");
}
