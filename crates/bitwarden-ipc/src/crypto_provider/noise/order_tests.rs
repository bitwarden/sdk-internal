//! Exact-order tests of the Noise session lifecycle between two clients.
//!
//! Every frame waits in the receiver's inbox until the test pumps it, so each test pins one
//! interleaving of handshakes, transport frames, reloads, and invalidations.

use std::{collections::HashMap, time::Duration};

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
        let destination = other(self.side).endpoint();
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
    fn clear_session(&self) {
        self.sessions.clear();
    }

    fn has_session(&self) -> bool {
        self.sessions.has_session(&other(self.side).endpoint())
    }

    /// Returns the payloads delivered to subscribers since the last call.
    fn take_delivered(&mut self) -> Vec<u8> {
        let mut payloads = Vec::new();
        while let Ok(message) = self.inbox.receiver.try_recv() {
            payloads.extend(message.payload);
        }
        payloads
    }
}

fn other(side: Side) -> Side {
    match side {
        A => B,
        B => A,
    }
}

/// Names the Noise frame a pumped message carries, e.g. "HandshakeStart".
fn frame_name(message: &OutgoingMessage) -> &'static str {
    match Frame::from_cbor(&message.payload) {
        Ok(Frame::HandshakeStart(_)) => "HandshakeStart",
        Ok(Frame::HandshakeFinish(_)) => "HandshakeFinish",
        Ok(Frame::TransportFrame(_)) => "TransportFrame",
        Ok(Frame::CryptoInvalidated) => "CryptoInvalidated",
        Err(()) => "malformed",
    }
}

/// Pumps one message to each side in `order` and asserts the frame each one carried.
async fn deliver_in_order(net: &PumpedNetwork, order: &[(Side, &str)]) {
    for (step, (to, expected)) in order.iter().enumerate() {
        let message = net.pump(*to).await;
        assert_eq!(
            frame_name(&message),
            *expected,
            "step {step}: frame pumped to {to:?}"
        );
    }
}

async fn assert_nothing_queued(net: &PumpedNetwork) {
    assert_eq!(net.queued(A).await, 0, "frames left for A");
    assert_eq!(net.queued(B).await, 0, "frames left for B");
}

async fn start_peers() -> (PumpedNetwork, Peer, Peer) {
    let (net, backend_a, backend_b) = PumpedNetwork::new();
    let a = Peer::start(A, backend_a).await;
    let b = Peer::start(B, backend_b).await;
    (net, a, b)
}

/// Runs a first send from `from`, which handshakes, and asserts it arrives.
async fn send_with_handshake(net: &PumpedNetwork, from: &mut Peer, to: &mut Peer, payload: u8) {
    let send = from.send(payload);
    deliver_in_order(
        net,
        &[
            (to.side, "HandshakeStart"),
            (from.side, "HandshakeFinish"),
            (to.side, "TransportFrame"),
        ],
    )
    .await;
    send.await.unwrap().unwrap();

    assert_eq!(to.take_delivered(), vec![payload]);
    assert_nothing_queued(net).await;
}

/// Sends from `from` over the existing session and asserts it arrives.
async fn send_transport_message(net: &PumpedNetwork, from: &mut Peer, to: &mut Peer, payload: u8) {
    let send = from.send(payload);
    deliver_in_order(net, &[(to.side, "TransportFrame")]).await;
    send.await.unwrap().unwrap();

    assert_eq!(to.take_delivered(), vec![payload]);
    assert_nothing_queued(net).await;
}

/// A sends to B with no session.
///
/// The send handshakes first. Later sends in both directions reuse the session.
#[tokio::test(start_paused = true)]
async fn first_send_performs_handshake() {
    let (net, mut a, mut b) = start_peers().await;

    send_with_handshake(&net, &mut a, &mut b, 1).await;
    send_transport_message(&net, &mut a, &mut b, 2).await;
    send_transport_message(&net, &mut b, &mut a, 3).await;
}

/// B reloads and loses its session, then sends to A.
///
/// B's handshake replaces A's session. Nothing is lost.
#[tokio::test(start_paused = true)]
async fn reloaded_device_sends_first() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    b.clear_session();
    send_with_handshake(&net, &mut b, &mut a, 2).await;
    send_transport_message(&net, &mut a, &mut b, 3).await;
}

/// B reloads and loses its session, then A sends to B.
///
/// B cannot decrypt the frame, drops it, and replies CryptoInvalidated. A's send still returns
/// Ok. Both sides reset, and the next send handshakes.
#[tokio::test(start_paused = true)]
async fn send_to_reloaded_device_lost() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    b.clear_session();
    let lost = a.send(2);
    deliver_in_order(&net, &[(B, "TransportFrame"), (A, "CryptoInvalidated")]).await;

    // The send reports success although B dropped the frame.
    lost.await.unwrap().unwrap();
    assert_eq!(b.take_delivered(), Vec::<u8>::new());
    assert!(!a.has_session());
    assert!(!b.has_session());
    assert_nothing_queued(&net).await;

    send_with_handshake(&net, &mut a, &mut b, 3).await;
}

/// A frame from B's old session reaches A while A handshakes.
///
/// A drops it, and the handshake completes.
#[tokio::test(start_paused = true)]
async fn stale_frame_during_handshake() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    let stale = b.send(2);
    stale.await.unwrap().unwrap();

    a.clear_session();
    let fresh = a.send(3);
    deliver_in_order(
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
        a.take_delivered(),
        Vec::<u8>::new(),
        "stale frame must be dropped"
    );
    assert_eq!(b.take_delivered(), vec![3]);
    assert_nothing_queued(&net).await;

    send_transport_message(&net, &mut b, &mut a, 4).await;
}

/// A and B handshake at the same time.
///
/// Each receives the other's HandshakeStart while its own is pending, resets, and replies
/// CryptoInvalidated. Both sends fail without waiting for the timeout. The next send handshakes.
#[tokio::test(start_paused = true)]
async fn simultaneous_handshakes_abort() {
    let (net, mut a, mut b) = start_peers().await;

    let send_a = a.send(1);
    let send_b = b.send(2);
    deliver_in_order(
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

    assert_eq!(a.take_delivered(), Vec::<u8>::new());
    assert_eq!(b.take_delivered(), Vec::<u8>::new());
    assert!(!a.has_session());
    assert!(!b.has_session());
    assert_nothing_queued(&net).await;

    send_with_handshake(&net, &mut a, &mut b, 3).await;
}

/// B's HandshakeStart reaches A while A's send on the old session is still in the transport.
///
/// A applies the Start after the send returns, so the old-key frame reaches B first. B is
/// handshaking and drops it. The new session is kept.
#[tokio::test(start_paused = true)]
async fn start_waits_for_inflight_send() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    b.clear_session();
    let hold = net.hold_next_send(A);
    let send_a = a.send(2);
    let send_b = b.send(3);
    deliver_in_order(&net, &[(A, "HandshakeStart")]).await;

    drop(hold);
    deliver_in_order(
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

    assert_eq!(a.take_delivered(), vec![3], "new session must be used");
    assert_eq!(
        b.take_delivered(),
        Vec::<u8>::new(),
        "old-key frame is dropped"
    );
    assert!(a.has_session());
    assert!(b.has_session());
    assert_nothing_queued(&net).await;

    send_transport_message(&net, &mut a, &mut b, 4).await;
}

/// A's HandshakeFinish never arrives.
///
/// A's send fails after the handshake timeout. When the Finish arrives late, A replies
/// CryptoInvalidated and both sides reset.
#[tokio::test(start_paused = true)]
async fn missing_finish_times_out() {
    let (net, mut a, mut b) = start_peers().await;

    let send = a.send(1);
    deliver_in_order(&net, &[(B, "HandshakeStart")]).await;
    assert_eq!(net.queued(A).await, 1);

    // Drop the Finish: let A's handshake time out without delivering it.
    assert!(send.await.unwrap().is_err());
    assert!(!a.has_session());
    assert!(b.has_session());

    // The stale Finish reaches A outside a handshake. A invalidates B's session.
    deliver_in_order(&net, &[(A, "HandshakeFinish"), (B, "CryptoInvalidated")]).await;
    assert!(!a.has_session());
    assert!(!b.has_session());

    send_with_handshake(&net, &mut a, &mut b, 2).await;
}

/// A CryptoInvalidated from B's reset reaches A while A handshakes.
///
/// A ignores it, and the handshake completes.
#[tokio::test(start_paused = true)]
async fn stale_reset_during_handshake() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    // B reloads. A sends twice on the dead session; B answers each with CryptoInvalidated.
    b.clear_session();
    a.send(2).await.unwrap().unwrap();
    a.send(3).await.unwrap().unwrap();
    deliver_in_order(&net, &[(B, "TransportFrame"), (B, "TransportFrame")]).await;
    assert_eq!(
        net.queued(A).await,
        2,
        "trigger: two CryptoInvalidated queued"
    );
    deliver_in_order(&net, &[(A, "CryptoInvalidated")]).await;
    assert!(!a.has_session());

    // A handshakes; the second, stale CryptoInvalidated arrives while it is pending.
    let fresh = a.send(4);
    deliver_in_order(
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
    deliver_in_order(&net, &[(B, "TransportFrame")]).await;
    assert_eq!(b.take_delivered(), vec![4]);
}

/// A queues a send while it answers B's HandshakeStart.
///
/// The HandshakeFinish goes out first. B is still handshaking until the Finish arrives, so an
/// earlier frame would be dropped.
#[tokio::test(start_paused = true)]
async fn finish_precedes_queued_send() {
    let (net, mut a, mut b) = start_peers().await;

    let hold = net.hold_next_send(A);
    let send_b = b.send(1);
    deliver_in_order(&net, &[(A, "HandshakeStart")]).await;
    let send_a = a.send(2);
    net.queued(B).await;

    drop(hold);
    deliver_in_order(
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

    assert_eq!(a.take_delivered(), vec![1]);
    assert_eq!(b.take_delivered(), vec![2]);
    assert_nothing_queued(&net).await;
}

/// A HandshakeFinish from A's timed-out handshake arrives during A's next handshake.
///
/// A ignores it, and the next handshake completes.
#[tokio::test(start_paused = true)]
async fn stale_finish_during_handshake() {
    let (net, a, mut b) = start_peers().await;

    let send = a.send(1);
    deliver_in_order(&net, &[(B, "HandshakeStart")]).await;
    assert!(send.await.unwrap().is_err(), "trigger: handshake timed out");

    let send = a.send(2);
    deliver_in_order(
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

    assert_eq!(b.take_delivered(), vec![2]);
    assert_nothing_queued(&net).await;
}

/// The send that started A's handshake is cancelled while a second send waits on it.
///
/// The second send handshakes itself at once, without waiting for the handshake timeout. A ignores
/// the cancelled handshake's Finish.
#[tokio::test(start_paused = true)]
async fn waiter_retries_after_cancel() {
    let (net, a, mut b) = start_peers().await;

    let first = a.send(1);
    let second = a.send(2);
    assert_eq!(net.queued(B).await, 1, "trigger: one handshake pending");
    let started = tokio::time::Instant::now();
    first.abort();

    // Nothing reaches A, so only the cancelled handshake can wake the waiting send.
    assert_eq!(
        net.queued(B).await,
        2,
        "the waiting send must handshake without waiting for the handshake timeout"
    );
    assert!(started.elapsed() < Duration::from_secs(1));

    deliver_in_order(
        &net,
        &[
            (B, "HandshakeStart"),
            (B, "HandshakeStart"),
            // The cancelled handshake's Finish does not verify and is ignored.
            (A, "HandshakeFinish"),
            (A, "HandshakeFinish"),
            (B, "TransportFrame"),
        ],
    )
    .await;
    second.await.unwrap().unwrap();

    assert_eq!(b.take_delivered(), vec![2]);
    assert_nothing_queued(&net).await;
}

/// A and B handshake at the same time while a second send on A waits.
///
/// A's CryptoInvalidated reaches B before the second send's HandshakeStart, so B keeps the
/// session that send establishes and its message arrives.
#[tokio::test(start_paused = true)]
async fn collision_reset_before_retry() {
    let (net, a, mut b) = start_peers().await;

    let first = a.send(1);
    let second = a.send(2);
    let send_b = b.send(3);
    assert_eq!(net.queued(B).await, 1, "trigger: one A handshake pending");
    assert_eq!(net.queued(A).await, 1, "trigger: one B handshake pending");

    // A's collision reply waits in the transport.
    let hold = net.hold_next_send(A);
    deliver_in_order(&net, &[(A, "HandshakeStart")]).await;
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
    assert_eq!(b.take_delivered(), vec![2], "second payload must arrive");
}

/// A sends several messages at once with no session.
///
/// The first send handshakes while the others wait. All of them arrive in the order they were sent.
#[tokio::test(start_paused = true)]
async fn concurrent_first_sends_keep_order() {
    let (net, a, mut b) = start_peers().await;

    let payloads: Vec<u8> = (1..=8).collect();
    let sends: Vec<_> = payloads.iter().map(|payload| a.send(*payload)).collect();
    assert_eq!(net.queued(B).await, 1, "trigger: one handshake pending");

    deliver_in_order(&net, &[(B, "HandshakeStart"), (A, "HandshakeFinish")]).await;
    for _ in &payloads {
        deliver_in_order(&net, &[(B, "TransportFrame")]).await;
    }
    for send in sends {
        send.await.unwrap().unwrap();
    }

    assert_eq!(b.take_delivered(), payloads);
    assert_nothing_queued(&net).await;
}
