//! Exact-order tests of the Noise session lifecycle between two clients.
//!
//! Every frame waits in the receiver's inbox until the test pumps it, so each test pins one
//! interleaving of handshakes, transport frames, reloads, and invalidations.

use std::{collections::HashMap, time::Duration};

use Side::{A, B};
use bitwarden_threading::cancellation_token::CancellationToken;
use tokio::task::JoinHandle;

use super::invariants::{self, SendLedger};
use crate::{
    IpcClientImpl, SendError,
    crypto_provider::noise::{
        crypto_provider::{Frame, NoiseCryptoProvider, NoiseCryptoProviderState, SessionsProbe},
        handshake::{CipherSuite, HandshakeStartMessage},
    },
    error::ErrorKind,
    ipc_client::IpcClientSubscription,
    ipc_client_trait::IpcClient,
    message::OutgoingMessage,
    traits::{InMemorySessionRepository, PumpedBackend, PumpedNetwork, Side, WireEvent},
};

type Client = IpcClientImpl<
    NoiseCryptoProvider,
    PumpedBackend,
    InMemorySessionRepository<NoiseCryptoProviderState>,
>;

/// One side's client, its sessions, and everything it sent and delivered.
struct Peer {
    side: Side,
    client: Client,
    sessions: SessionsProbe,
    inbox: IpcClientSubscription,
    /// Stops the client's receive loop when cancelled.
    stop: CancellationToken,
    /// Every send started with [`Peer::send`].
    sends: SendLedger,
    /// Every payload delivered to subscribers, in order.
    delivered: Vec<u8>,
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
        let stop = CancellationToken::new();
        client.start(Some(stop.clone())).await.unwrap();
        let inbox = client.subscribe(None).await.unwrap();

        Peer {
            side,
            client,
            sessions,
            inbox,
            stop,
            sends: SendLedger::default(),
            delivered: Vec::new(),
        }
    }

    /// Sends `payload` to the peer in the background. Completes once the handshake, if any, is
    /// pumped through.
    fn send(&self, payload: u8) -> JoinHandle<Result<(), SendError>> {
        let client = self.client.clone();
        let destination = other(self.side).endpoint();
        self.sends.spawn(payload, async move {
            client
                .send(OutgoingMessage {
                    payload: vec![payload],
                    destination,
                    topic: None,
                })
                .await
        })
    }

    /// Stops the client's receive loop, and waits until every task is idle. Frames pumped to a
    /// stopped side panic in [`PumpedNetwork::pump`].
    async fn stop(&self, net: &PumpedNetwork) {
        self.stop.cancel();
        net.queued(self.side).await;
        assert!(
            !self.client.is_running(),
            "trigger: {:?} stopped",
            self.side
        );
    }

    /// Starts the client's receive loop again after [`Peer::stop`]. Sessions are kept.
    async fn restart(&mut self) {
        self.take_delivered();
        self.stop = CancellationToken::new();
        self.client.start(Some(self.stop.clone())).await.unwrap();
        self.inbox = self.client.subscribe(None).await.unwrap();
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
        self.delivered.extend(&payloads);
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

/// Pumps every queued frame, B's first, until neither side has frames left.
async fn pump_until_idle(net: &PumpedNetwork) {
    while net.queued(A).await + net.queued(B).await > 0 {
        let to = if net.queued(B).await > 0 { B } else { A };
        net.pump(to).await;
    }
}

/// What the end-of-test check in [`check_invariants`] accepts besides the defaults.
#[derive(Default)]
struct Allowed {
    /// Payloads whose send returned Ok and that the peer never delivers.
    lost: Vec<u8>,
    /// Sides whose client stopped on a local fault.
    stopped: Vec<Side>,
}

impl Allowed {
    fn lost(payloads: &[u8]) -> Self {
        Allowed {
            lost: payloads.to_vec(),
            ..Allowed::default()
        }
    }

    fn stopped(side: Side) -> Self {
        Allowed {
            stopped: vec![side],
            ..Allowed::default()
        }
    }
}

/// Payloads of the round trip at the end of [`check_invariants`]. No test sends them itself.
const CANARY_A: u8 = 254;
const CANARY_B: u8 = 255;

/// Asserts the invariants every two-client run keeps, at the end of a test. See
/// [`invariants`] for the list.
async fn check_invariants(net: &PumpedNetwork, a: &mut Peer, b: &mut Peer, allowed: Allowed) {
    // Every send ends, and the run is quiescent.
    invariants::assert_sends_end([(A, &a.sends), (B, &b.sends)]).await;
    assert_nothing_queued(net).await;

    // Only a local fault stops a client (I14).
    for peer in [&*a, &*b] {
        assert_eq!(
            peer.client.is_running(),
            !allowed.stopped.contains(&peer.side),
            "I14: is the client of {:?} running",
            peer.side
        );
    }

    // No one-sided session at quiescence (I9).
    assert_eq!(
        a.has_session(),
        b.has_session(),
        "I9: A and B disagree on whether a session exists"
    );

    // Every Ok send arrives, in order and once (I5, I13).
    a.take_delivered();
    b.take_delivered();
    invariants::assert_deliveries(B, &a.sends, &b.delivered, &allowed.lost);
    invariants::assert_deliveries(A, &b.sends, &a.delivered, &allowed.lost);

    // A message in each direction gets through, so the keys agree or both sides recover (I1, I9).
    if allowed.stopped.is_empty() {
        assert_canary(net, a, b, CANARY_A).await;
        assert_canary(net, b, a, CANARY_B).await;
    }

    invariants::assert_wire(&net.wire());
}

/// Sends `payload` from `from`, pumps until idle, and asserts that `to` delivers it.
async fn assert_canary(net: &PumpedNetwork, from: &Peer, to: &mut Peer, payload: u8) {
    let send = from.send(payload);
    pump_until_idle(net).await;
    send.await.unwrap().unwrap();
    assert_eq!(
        to.take_delivered(),
        vec![payload],
        "I9: canary from {:?}",
        from.side
    );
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

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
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

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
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

    check_invariants(&net, &mut a, &mut b, Allowed::lost(&[2])).await;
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

    check_invariants(&net, &mut a, &mut b, Allowed::lost(&[2])).await;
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

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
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

    check_invariants(&net, &mut a, &mut b, Allowed::lost(&[2])).await;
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

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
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

    check_invariants(&net, &mut a, &mut b, Allowed::lost(&[2, 3])).await;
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

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

/// A HandshakeFinish from A's timed-out handshake arrives during A's next handshake.
///
/// A ignores it, and the next handshake completes.
#[tokio::test(start_paused = true)]
async fn stale_finish_during_handshake() {
    let (net, mut a, mut b) = start_peers().await;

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

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

/// The send that started A's handshake is cancelled while a second send waits on it.
///
/// The second send handshakes itself at once, without waiting for the handshake timeout. A ignores
/// the cancelled handshake's Finish.
#[tokio::test(start_paused = true)]
async fn waiter_retries_after_cancel() {
    let (net, mut a, mut b) = start_peers().await;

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

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

/// A and B handshake at the same time while a second send on A waits.
///
/// A's CryptoInvalidated reaches B before the second send's HandshakeStart, so B keeps the
/// session that send establishes and its message arrives.
#[tokio::test(start_paused = true)]
async fn collision_reset_before_retry() {
    let (net, mut a, mut b) = start_peers().await;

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

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

/// How [`abandoned_handshakes_answer_stale_starts`] ends both handshakes.
enum Abandon {
    /// Both sends are cancelled.
    Cancel,
    /// Both handshakes time out.
    Timeout,
    /// Both sends are cancelled and both sides reload.
    Reload,
}

/// A and B handshake at the same time, and both handshakes end before either Start arrives.
///
/// Each side then answers the other's stale Start as responder, so for a moment both hold a
/// session with different keys. The Finish replies do not match a handshake, so both reset, and
/// the next sends handshake.
async fn abandoned_handshakes_answer_stale_starts(abandon: Abandon) {
    let (net, mut a, mut b) = start_peers().await;

    let send_a = a.send(2);
    let send_b = b.send(11);
    assert_eq!(net.queued(A).await, 1, "trigger: B's handshake pending");
    assert_eq!(net.queued(B).await, 1, "trigger: A's handshake pending");
    match abandon {
        Abandon::Cancel | Abandon::Reload => {
            send_a.abort();
            send_b.abort();
            assert!(send_a.await.unwrap_err().is_cancelled());
            assert!(send_b.await.unwrap_err().is_cancelled());
            if matches!(abandon, Abandon::Reload) {
                a.clear_session();
                b.clear_session();
            }
        }
        Abandon::Timeout => {
            assert!(send_a.await.unwrap().is_err(), "trigger: A timed out");
            assert!(send_b.await.unwrap().is_err(), "trigger: B timed out");
        }
    }

    deliver_in_order(&net, &[(A, "HandshakeStart"), (B, "HandshakeStart")]).await;
    assert!(
        a.has_session() && b.has_session(),
        "trigger: both answered as responder"
    );

    deliver_in_order(
        &net,
        &[
            (A, "HandshakeFinish"),
            (B, "HandshakeFinish"),
            (B, "CryptoInvalidated"),
            (A, "CryptoInvalidated"),
        ],
    )
    .await;
    assert!(!a.has_session());
    assert!(!b.has_session());
    assert_nothing_queued(&net).await;

    send_with_handshake(&net, &mut a, &mut b, 3).await;
    send_transport_message(&net, &mut b, &mut a, 12).await;

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

#[tokio::test(start_paused = true)]
async fn cancelled_handshakes_answer_stale_starts() {
    abandoned_handshakes_answer_stale_starts(Abandon::Cancel).await;
}

#[tokio::test(start_paused = true)]
async fn timed_out_handshakes_answer_stale_starts() {
    abandoned_handshakes_answer_stale_starts(Abandon::Timeout).await;
}

#[tokio::test(start_paused = true)]
async fn reloaded_handshakes_answer_stale_starts() {
    abandoned_handshakes_answer_stale_starts(Abandon::Reload).await;
}

/// What reaches A while A's collision reply waits in the transport and A's handshake times out.
enum WhileCut {
    /// B's handshake timed out too, and B answered A's Start with a HandshakeFinish.
    Finish,
    /// B's handshake timed out too, and B started a new handshake.
    Start,
}

/// B's handshake collides with A's, and A's CryptoInvalidated reply waits in the transport. B's
/// handshake times out, and B's next frame waits for A's lock. A's handshake timeout then cuts
/// the reply.
///
/// A's receive loop applies the waiting frame before A's handshake ends, and A's send fails. Both
/// sides converge.
async fn timeout_cuts_collision_reply(waiting: WhileCut) {
    let (net, mut a, mut b) = start_peers().await;

    // B's handshake starts 100ms before A's.
    let send_b = b.send(11);
    assert_eq!(net.queued(A).await, 1, "trigger: B's handshake pending");
    tokio::time::advance(Duration::from_millis(100)).await;
    let send_a = a.send(1);
    assert_eq!(net.queued(B).await, 1, "trigger: A's handshake pending");
    let hold = net.hold_next_send(A);

    // A's collision reply waits in the transport, holding A's lock.
    deliver_in_order(&net, &[(A, "HandshakeStart")]).await;
    assert_eq!(net.queued(B).await, 1, "trigger: reply is held");

    // B's handshake times out first.
    assert!(send_b.await.unwrap().is_err(), "trigger: B timed out");
    assert!(!send_a.is_finished(), "trigger: A's handshake still runs");

    let retry = match waiting {
        WhileCut::Finish => {
            deliver_in_order(&net, &[(B, "HandshakeStart")]).await;
            None
        }
        WhileCut::Start => Some(b.send(12)),
    };
    let waiting_frame = match waiting {
        WhileCut::Finish => "HandshakeFinish",
        WhileCut::Start => "HandshakeStart",
    };
    deliver_in_order(&net, &[(A, waiting_frame)]).await;

    // A's handshake times out and cuts the held reply.
    let result = send_a.await.unwrap();
    assert!(result.is_err(), "A's send must fail: {result:?}");
    drop(hold);

    match waiting {
        WhileCut::Finish => {
            // The Finish matched no handshake, so A reset and invalidated B's session.
            assert!(!a.has_session());
            deliver_in_order(&net, &[(B, "CryptoInvalidated")]).await;
        }
        WhileCut::Start => {
            // A answered B's new Start. B's retry then collides with A's stale Start, and B
            // invalidates A's session.
            assert!(a.has_session(), "A answered B's new Start");
            deliver_in_order(
                &net,
                &[
                    (B, "HandshakeStart"),
                    (B, "HandshakeFinish"),
                    (A, "CryptoInvalidated"),
                    (A, "CryptoInvalidated"),
                ],
            )
            .await;
        }
    }
    if let Some(retry) = retry {
        assert!(retry.await.unwrap().is_err(), "B's retry collided");
    }
    assert!(!a.has_session());
    assert!(!b.has_session());
    assert_nothing_queued(&net).await;

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

#[tokio::test(start_paused = true)]
async fn timeout_cuts_collision_reply_with_finish_waiting() {
    timeout_cuts_collision_reply(WhileCut::Finish).await;
}

#[tokio::test(start_paused = true)]
async fn timeout_cuts_collision_reply_with_start_waiting() {
    timeout_cuts_collision_reply(WhileCut::Start).await;
}

/// A's HandshakeStart write fails with `kind`, which is not fatal.
///
/// The send fails, A has no session and nothing reaches B, and the next send handshakes.
async fn failed_start_write_is_retried(kind: ErrorKind) {
    let (net, mut a, mut b) = start_peers().await;

    net.fail_next_send(A, kind);
    let result = a.send(1).await.unwrap();
    assert!(result.is_err(), "send must fail: {result:?}");
    assert!(!a.has_session());
    assert_nothing_queued(&net).await;

    send_with_handshake(&net, &mut a, &mut b, 2).await;

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

#[tokio::test(start_paused = true)]
async fn failed_start_write_is_retried_other() {
    failed_start_write_is_retried(ErrorKind::Other).await;
}

#[tokio::test(start_paused = true)]
async fn failed_start_write_is_retried_unreachable() {
    failed_start_write_is_retried(ErrorKind::Unreachable).await;
}

/// A's HandshakeStart write fails with a fatal error.
///
/// The send fails and A's client stops. B is unaffected.
#[tokio::test(start_paused = true)]
async fn fatal_start_write_stops_client() {
    let (net, mut a, mut b) = start_peers().await;

    net.fail_next_send(A, ErrorKind::Fatal);
    let result = a.send(1).await.unwrap();
    assert!(result.is_err(), "send must fail: {result:?}");
    assert!(!a.client.is_running());
    assert!(b.client.is_running());
    assert!(!a.has_session());
    assert_nothing_queued(&net).await;

    check_invariants(&net, &mut a, &mut b, Allowed::stopped(A)).await;
}

/// B reloads, and its CryptoInvalidated reply to A's frame fails with `kind`, which is not
/// fatal.
///
/// B keeps running without a session. A's next frame gets a CryptoInvalidated that arrives, both
/// sides reset, and the next send handshakes. Both frames sent on A's old session are lost.
async fn failed_invalidation_reply_is_repeated(kind: ErrorKind) {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    b.clear_session();
    a.send(2).await.unwrap().unwrap();
    net.fail_next_send(B, kind);
    deliver_in_order(&net, &[(B, "TransportFrame")]).await;
    assert_nothing_queued(&net).await;
    assert!(b.client.is_running());
    assert!(a.has_session(), "trigger: the reply did not reach A");

    a.send(3).await.unwrap().unwrap();
    deliver_in_order(&net, &[(B, "TransportFrame"), (A, "CryptoInvalidated")]).await;
    assert!(!a.has_session());
    assert!(!b.has_session());

    send_with_handshake(&net, &mut a, &mut b, 4).await;

    check_invariants(&net, &mut a, &mut b, Allowed::lost(&[2, 3])).await;
}

#[tokio::test(start_paused = true)]
async fn failed_invalidation_reply_is_repeated_other() {
    failed_invalidation_reply_is_repeated(ErrorKind::Other).await;
}

#[tokio::test(start_paused = true)]
async fn failed_invalidation_reply_is_repeated_unreachable() {
    failed_invalidation_reply_is_repeated(ErrorKind::Unreachable).await;
}

/// B reloads, and its CryptoInvalidated reply to A's frame fails with a fatal error.
///
/// B's client stops, and A is unaffected. After B restarts, A's next frame gets a
/// CryptoInvalidated, both sides reset, and the next send handshakes.
#[tokio::test(start_paused = true)]
async fn fatal_invalidation_reply_stops_client() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    b.clear_session();
    a.send(2).await.unwrap().unwrap();
    net.fail_next_send(B, ErrorKind::Fatal);
    deliver_in_order(&net, &[(B, "TransportFrame")]).await;
    assert_nothing_queued(&net).await;
    assert!(!b.client.is_running());
    assert!(a.client.is_running());
    assert!(a.has_session());

    b.restart().await;
    a.send(3).await.unwrap().unwrap();
    deliver_in_order(&net, &[(B, "TransportFrame"), (A, "CryptoInvalidated")]).await;
    assert!(!a.has_session());
    assert!(!b.has_session());

    send_with_handshake(&net, &mut a, &mut b, 4).await;

    check_invariants(&net, &mut a, &mut b, Allowed::lost(&[2, 3])).await;
}

/// A's receive fails with a recoverable error, then with a fatal one.
///
/// The recoverable error changes nothing: A keeps its session and delivers the next frame. The
/// fatal one stops A's client, and B is unaffected.
#[tokio::test(start_paused = true)]
async fn receive_errors_keep_or_stop_client_by_kind() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    net.fail_receive(A, ErrorKind::Other).await;
    assert!(a.client.is_running());
    assert!(a.has_session());
    send_transport_message(&net, &mut b, &mut a, 2).await;

    net.fail_receive(A, ErrorKind::Fatal).await;
    assert!(!a.client.is_running());
    assert!(b.client.is_running());
    assert!(a.has_session() && b.has_session());

    check_invariants(&net, &mut a, &mut b, Allowed::stopped(A)).await;
}

/// B's HandshakeStart waits in A's inbox when A starts its own handshake, whose Start write waits
/// in the transport.
///
/// A's receive loop waits for the lock, and then applies B's Start to A's pending handshake, a
/// collision. Both sides reset.
#[tokio::test(start_paused = true)]
async fn start_waits_behind_held_start_write() {
    let (net, mut a, mut b) = start_peers().await;

    let send_b = b.send(11);
    assert_eq!(net.queued(A).await, 1, "trigger: B's Start waits for A");
    let hold = net.hold_next_send(A);
    let send_a = a.send(1);
    deliver_in_order(&net, &[(A, "HandshakeStart")]).await;
    assert_eq!(net.queued(B).await, 0, "trigger: A's Start is held");

    drop(hold);
    deliver_in_order(
        &net,
        &[
            (B, "HandshakeStart"),
            (B, "CryptoInvalidated"),
            (A, "CryptoInvalidated"),
        ],
    )
    .await;
    assert!(send_a.await.unwrap().is_err(), "A's handshake collided");
    assert!(send_b.await.unwrap().is_err(), "B's handshake collided");
    assert!(!a.has_session());
    assert!(!b.has_session());

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

/// A frame from B reaches A's handshake after the send that started it was cancelled.
#[derive(Clone, Copy)]
enum OrphanFrame {
    /// B's HandshakeFinish for A's Start.
    Finish,
    /// A TransportFrame on B's session.
    Transport,
    /// B's CryptoInvalidated.
    Invalidated,
    /// A HandshakeStart that does not parse as a handshake message.
    InvalidStart,
}

/// A's send is cancelled while its handshake waits for B. Then `orphan` reaches A.
///
/// A treats the handshake as gone: a Finish or a TransportFrame gets a CryptoInvalidated, a
/// CryptoInvalidated or an invalid Start is dropped. Both sides end without a one-sided session,
/// and the next send handshakes.
async fn frame_reaches_cancelled_handshake(orphan: OrphanFrame) {
    let (net, mut a, mut b) = start_peers().await;
    let mut lost: &[u8] = &[];

    match orphan {
        OrphanFrame::Finish => {
            let send = a.send(1);
            deliver_in_order(&net, &[(B, "HandshakeStart")]).await;
            send.abort();
            assert!(send.await.unwrap_err().is_cancelled());

            deliver_in_order(&net, &[(A, "HandshakeFinish"), (B, "CryptoInvalidated")]).await;
        }
        OrphanFrame::Transport => {
            send_with_handshake(&net, &mut a, &mut b, 1).await;
            a.clear_session();
            let send = a.send(2);
            b.send(5).await.unwrap().unwrap();
            send.abort();
            assert!(send.await.unwrap_err().is_cancelled());

            deliver_in_order(
                &net,
                &[
                    (A, "TransportFrame"),
                    (B, "HandshakeStart"),
                    (B, "CryptoInvalidated"),
                    (A, "HandshakeFinish"),
                    (B, "CryptoInvalidated"),
                ],
            )
            .await;
            lost = &[5];
        }
        OrphanFrame::Invalidated => {
            send_with_handshake(&net, &mut a, &mut b, 1).await;
            b.clear_session();
            a.send(2).await.unwrap().unwrap();
            a.clear_session();
            let send = a.send(3);
            deliver_in_order(&net, &[(B, "TransportFrame")]).await;
            send.abort();
            assert!(send.await.unwrap_err().is_cancelled());

            deliver_in_order(&net, &[(A, "CryptoInvalidated")]).await;
            assert_eq!(net.queued(B).await, 1, "a CryptoInvalidated gets no reply");
            deliver_in_order(
                &net,
                &[
                    (B, "HandshakeStart"),
                    (A, "HandshakeFinish"),
                    (B, "CryptoInvalidated"),
                ],
            )
            .await;
            lost = &[2];
        }
        OrphanFrame::InvalidStart => {
            let send = a.send(1);
            assert_eq!(net.queued(B).await, 1, "trigger: A's handshake pending");
            send.abort();
            assert!(send.await.unwrap_err().is_cancelled());

            let invalid = Frame::HandshakeStart(HandshakeStartMessage {
                ciphersuite: CipherSuite::default(),
                noise_frame: vec![0; 3],
            });
            net.inject(A, invalid.to_cbor());
            deliver_in_order(&net, &[(A, "HandshakeStart")]).await;
            assert_eq!(net.queued(B).await, 1, "an invalid Start gets no reply");
            assert!(!a.has_session());

            deliver_in_order(
                &net,
                &[
                    (B, "HandshakeStart"),
                    (A, "HandshakeFinish"),
                    (B, "CryptoInvalidated"),
                ],
            )
            .await;
        }
    }
    assert!(!a.has_session());
    assert!(!b.has_session());
    assert_nothing_queued(&net).await;

    send_with_handshake(&net, &mut a, &mut b, 9).await;

    check_invariants(&net, &mut a, &mut b, Allowed::lost(lost)).await;
}

#[tokio::test(start_paused = true)]
async fn finish_reaches_cancelled_handshake() {
    frame_reaches_cancelled_handshake(OrphanFrame::Finish).await;
}

#[tokio::test(start_paused = true)]
async fn transport_frame_reaches_cancelled_handshake() {
    frame_reaches_cancelled_handshake(OrphanFrame::Transport).await;
}

#[tokio::test(start_paused = true)]
async fn invalidation_reaches_cancelled_handshake() {
    frame_reaches_cancelled_handshake(OrphanFrame::Invalidated).await;
}

#[tokio::test(start_paused = true)]
async fn invalid_start_reaches_cancelled_handshake() {
    frame_reaches_cancelled_handshake(OrphanFrame::InvalidStart).await;
}

/// A's send is cancelled while its HandshakeStart write waits in the transport.
///
/// The Start is never sent, and A's next send handshakes.
#[tokio::test(start_paused = true)]
async fn send_cancelled_during_start_write() {
    let (net, mut a, mut b) = start_peers().await;

    let hold = net.hold_next_send(A);
    let send = a.send(1);
    assert_eq!(net.queued(B).await, 0, "trigger: Start is held");
    send.abort();
    assert!(send.await.unwrap_err().is_cancelled());
    drop(hold);
    assert_nothing_queued(&net).await;

    send_with_handshake(&net, &mut a, &mut b, 2).await;

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

/// A's send is cancelled while its collision reply waits in the transport.
///
/// The reply is never sent. B resets on its own collision, and both sides converge.
#[tokio::test(start_paused = true)]
async fn send_cancelled_during_collision_reply() {
    let (net, mut a, mut b) = start_peers().await;

    let send_a = a.send(1);
    let send_b = b.send(2);
    assert_eq!(net.queued(B).await, 1, "trigger: A's handshake pending");
    let hold = net.hold_next_send(A);
    deliver_in_order(&net, &[(A, "HandshakeStart")]).await;
    assert_eq!(net.queued(B).await, 1, "trigger: A's reply is held");

    send_a.abort();
    assert!(send_a.await.unwrap_err().is_cancelled());
    drop(hold);
    assert_eq!(net.queued(B).await, 1, "the reply is never sent");
    assert!(!a.has_session());

    deliver_in_order(&net, &[(B, "HandshakeStart"), (A, "CryptoInvalidated")]).await;
    assert!(send_b.await.unwrap().is_err(), "B's handshake collided");
    assert!(!a.has_session());
    assert!(!b.has_session());

    send_with_handshake(&net, &mut a, &mut b, 3).await;

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

/// A's send is cancelled while its TransportFrame write waits in the transport.
///
/// The frame is never sent. A's next frame uses the next nonce, and B accepts it.
#[tokio::test(start_paused = true)]
async fn send_cancelled_during_transport_write() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    let hold = net.hold_next_send(A);
    let send = a.send(2);
    assert_eq!(net.queued(B).await, 0, "trigger: frame is held");
    send.abort();
    assert!(send.await.unwrap_err().is_cancelled());
    drop(hold);
    assert_nothing_queued(&net).await;

    send_transport_message(&net, &mut a, &mut b, 3).await;

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

/// A second send on A is cancelled while it waits for the lock that A's first send holds during
/// its transport write.
///
/// Nothing of the second send reaches B, and the first send arrives.
#[tokio::test(start_paused = true)]
async fn send_cancelled_while_waiting_for_lock() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    let hold = net.hold_next_send(A);
    let first = a.send(2);
    let second = a.send(3);
    assert_eq!(net.queued(B).await, 0, "trigger: first frame is held");
    second.abort();
    assert!(second.await.unwrap_err().is_cancelled());

    drop(hold);
    deliver_in_order(&net, &[(B, "TransportFrame")]).await;
    first.await.unwrap().unwrap();
    assert_eq!(b.take_delivered(), vec![2]);
    assert_nothing_queued(&net).await;

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

/// A second send on A is cancelled while it waits for A's pending handshake.
///
/// The handshake completes, and the first send arrives.
#[tokio::test(start_paused = true)]
async fn send_cancelled_while_waiting_for_handshake() {
    let (net, mut a, mut b) = start_peers().await;

    let first = a.send(1);
    let second = a.send(2);
    assert_eq!(net.queued(B).await, 1, "trigger: one handshake pending");
    second.abort();
    assert!(second.await.unwrap_err().is_cancelled());

    deliver_in_order(
        &net,
        &[
            (B, "HandshakeStart"),
            (A, "HandshakeFinish"),
            (B, "TransportFrame"),
        ],
    )
    .await;
    first.await.unwrap().unwrap();
    assert_eq!(b.take_delivered(), vec![1]);
    assert_nothing_queued(&net).await;

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}

/// B reloads, and B's receive loop stops while its CryptoInvalidated reply to A's frame waits in
/// the transport.
///
/// The reply is never sent. After B restarts, A's next frame gets a CryptoInvalidated, both sides
/// reset, and the next send handshakes.
#[tokio::test(start_paused = true)]
async fn loop_stopped_during_invalidation_reply() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    b.clear_session();
    a.send(2).await.unwrap().unwrap();
    let hold = net.hold_next_send(B);
    deliver_in_order(&net, &[(B, "TransportFrame")]).await;
    b.stop(&net).await;
    drop(hold);
    assert_nothing_queued(&net).await;
    assert!(a.has_session(), "trigger: the reply did not reach A");

    b.restart().await;
    a.send(3).await.unwrap().unwrap();
    deliver_in_order(&net, &[(B, "TransportFrame"), (A, "CryptoInvalidated")]).await;
    assert!(!a.has_session());
    assert!(!b.has_session());

    send_with_handshake(&net, &mut a, &mut b, 4).await;

    check_invariants(&net, &mut a, &mut b, Allowed::lost(&[2, 3])).await;
}

/// B's receive loop stops while it waits for the lock that B's own transport write holds.
///
/// The frame the loop was applying is lost. B's write completes, and after B restarts both
/// directions keep the session.
#[tokio::test(start_paused = true)]
async fn loop_stopped_while_waiting_for_lock() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;

    let hold = net.hold_next_send(B);
    let send_b = b.send(5);
    a.send(2).await.unwrap().unwrap();
    deliver_in_order(&net, &[(B, "TransportFrame")]).await;
    b.stop(&net).await;

    drop(hold);
    send_b.await.unwrap().unwrap();
    b.restart().await;
    deliver_in_order(&net, &[(A, "TransportFrame")]).await;
    assert_eq!(a.take_delivered(), vec![5]);
    assert!(a.has_session() && b.has_session());

    send_transport_message(&net, &mut a, &mut b, 3).await;

    check_invariants(&net, &mut a, &mut b, Allowed::lost(&[2])).await;
}

/// A handshakes with B twice.
///
/// Each handshake uses fresh ephemeral keys, so the two HandshakeStart and the two
/// HandshakeFinish messages differ.
#[tokio::test(start_paused = true)]
async fn each_handshake_uses_fresh_keys() {
    let (net, mut a, mut b) = start_peers().await;
    send_with_handshake(&net, &mut a, &mut b, 1).await;
    a.clear_session();
    b.clear_session();
    send_with_handshake(&net, &mut a, &mut b, 2).await;

    let handshakes: Vec<Vec<u8>> = net
        .wire()
        .into_iter()
        .filter_map(|event| match event {
            WireEvent::Sent { message, .. } => match Frame::from_cbor(&message.payload) {
                Ok(Frame::HandshakeStart(start)) => Some(start.noise_frame),
                Ok(Frame::HandshakeFinish(finish)) => Some(finish.noise_frame),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(handshakes.len(), 4, "trigger: two handshakes");
    assert_ne!(handshakes[0], handshakes[2], "HandshakeStart repeated");
    assert_ne!(handshakes[1], handshakes[3], "HandshakeFinish repeated");

    check_invariants(&net, &mut a, &mut b, Allowed::default()).await;
}
