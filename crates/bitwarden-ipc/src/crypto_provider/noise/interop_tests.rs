//! Interop tests between the current provider and the vendored one from `main`.
//!
//! Side A runs the vendored provider, which re-handshakes after 300s. Side B runs the current
//! one. Every frame is pumped explicitly, so each test pins the exact order.

use std::{collections::HashMap, sync::Arc};

use Side::{A, B};
use tokio::task::JoinHandle;

use crate::{
    IpcClientImpl, SendError,
    crypto_provider::{
        noise::crypto_provider::{
            Frame, NoiseCryptoProvider, NoiseCryptoProviderState, SessionsProbe,
        },
        vendored_2026_11_1_ipc::crypto_provider as vendored,
    },
    endpoint::Endpoint,
    ipc_client::IpcClientSubscription,
    ipc_client_trait::IpcClient,
    message::OutgoingMessage,
    traits::{InMemorySessionRepository, PumpedBackend, PumpedNetwork, SessionRepository, Side},
};

/// Vendored sessions, shared with the test so it can expire or wipe them.
#[derive(Clone, Default)]
struct VendoredSessions(Arc<InMemorySessionRepository<vendored::NoiseCryptoProviderState>>);

impl VendoredSessions {
    /// Ages the session with B past the re-handshake interval.
    async fn expire(&self) {
        self.0
            .write()
            .await
            .get_mut(&B.endpoint())
            .expect("A should have a session with B")
            .expire();
    }

    async fn has_session(&self) -> bool {
        self.0.read().await.contains_key(&B.endpoint())
    }
}

impl SessionRepository<vendored::NoiseCryptoProviderState> for VendoredSessions {
    type GetError = ();
    type SaveError = ();
    type RemoveError = ();

    async fn get(
        &self,
        destination: Endpoint,
    ) -> Result<Option<vendored::NoiseCryptoProviderState>, ()> {
        self.0.get(destination).await
    }

    async fn save(
        &self,
        destination: Endpoint,
        session: vendored::NoiseCryptoProviderState,
    ) -> Result<(), ()> {
        self.0.save(destination, session).await
    }

    async fn remove(&self, destination: Endpoint) -> Result<(), ()> {
        self.0.remove(destination).await
    }
}

type VendoredClient = IpcClientImpl<vendored::NoiseCryptoProvider, PumpedBackend, VendoredSessions>;
type CurrentClient = IpcClientImpl<
    NoiseCryptoProvider,
    PumpedBackend,
    InMemorySessionRepository<NoiseCryptoProviderState>,
>;

struct Net {
    net: PumpedNetwork,
    a: VendoredClient,
    a_sessions: VendoredSessions,
    a_inbox: IpcClientSubscription,
    b: CurrentClient,
    b_sessions: SessionsProbe,
    b_inbox: IpcClientSubscription,
}

impl Net {
    async fn start() -> Self {
        let (net, backend_a, backend_b) = PumpedNetwork::new();

        let a_sessions = VendoredSessions::default();
        let a = IpcClientImpl::new(
            vendored::NoiseCryptoProvider::new(),
            backend_a,
            a_sessions.clone(),
        );
        a.start(None).await.unwrap();
        let a_inbox = a.subscribe(None).await.unwrap();

        let provider = NoiseCryptoProvider::new();
        let b_sessions = provider.probe();
        let b = IpcClientImpl::new(
            provider,
            backend_b,
            InMemorySessionRepository::new(HashMap::new()),
        );
        b.start(None).await.unwrap();
        let b_inbox = b.subscribe(None).await.unwrap();

        Net {
            net,
            a,
            a_sessions,
            a_inbox,
            b,
            b_sessions,
            b_inbox,
        }
    }

    /// Sends `payload` from `from` to its peer in the background.
    fn send(&self, from: Side, payload: u8) -> JoinHandle<Result<(), SendError>> {
        let message = OutgoingMessage {
            payload: vec![payload],
            destination: peer(from).endpoint(),
            topic: None,
        };
        match from {
            A => {
                let client = self.a.clone();
                tokio::spawn(async move { client.send(message).await })
            }
            B => {
                let client = self.b.clone();
                tokio::spawn(async move { client.send(message).await })
            }
        }
    }

    /// Pumps one message to each side in `order` and asserts the frame each one carried.
    async fn pump(&self, order: &[(Side, &str)]) {
        for (step, (to, expected)) in order.iter().enumerate() {
            let message = self.net.pump(*to).await;
            assert_eq!(
                frame(&message),
                *expected,
                "step {step}: frame pumped to {to:?}"
            );
        }
    }

    /// Returns the payloads `side` delivered to subscribers since the last call.
    fn delivered(&mut self, side: Side) -> Vec<u8> {
        let inbox = match side {
            A => &mut self.a_inbox,
            B => &mut self.b_inbox,
        };
        let mut payloads = Vec::new();
        while let Ok(message) = inbox.receiver.try_recv() {
            payloads.extend(message.payload);
        }
        payloads
    }

    /// Wipes `side`'s sessions, as a process reload does.
    async fn clear_session(&self, side: Side) {
        match side {
            A => self.a_sessions.0.write().await.clear(),
            B => self.b_sessions.clear(),
        }
    }

    async fn assert_idle(&self) {
        assert_eq!(self.net.queued(A).await, 0, "frames left for A");
        assert_eq!(self.net.queued(B).await, 0, "frames left for B");
    }

    /// Sends `payload` over the existing session and asserts it arrives.
    async fn send_transport_message(&mut self, from: Side, payload: u8) {
        let send = self.send(from, payload);
        self.pump(&[(peer(from), "TransportFrame")]).await;
        send.await.unwrap().unwrap();

        assert_eq!(self.delivered(peer(from)), vec![payload]);
        self.assert_idle().await;
    }

    /// Sends from `from`, which handshakes first, and asserts the message arrives.
    async fn handshake(&mut self, from: Side, payload: u8) {
        let send = self.send(from, payload);
        self.pump(&[
            (peer(from), "HandshakeStart"),
            (from, "HandshakeFinish"),
            (peer(from), "TransportFrame"),
        ])
        .await;
        send.await.unwrap().unwrap();

        assert_eq!(self.delivered(peer(from)), vec![payload]);
        self.assert_idle().await;
    }

    /// Exchanges `rounds` messages in each direction, starting at payload `first`.
    async fn perform_pingpong_test(&mut self, first: u8, rounds: u8) {
        for i in 0..rounds {
            self.send_transport_message(A, first + 2 * i).await;
            self.send_transport_message(B, first + 2 * i + 1).await;
        }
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

/// The two providers connect, chat, survive a vendored re-handshake and a handshake from the
/// current side, and keep chatting.
#[tokio::test(start_paused = true)]
async fn interop_session_lifecycle() {
    let mut net = Net::start().await;

    // The vendored side connects first.
    net.handshake(A, 1).await;
    net.perform_pingpong_test(10, 20).await;

    // Its session ages past 300s. The next send re-handshakes, and B replaces its session.
    net.a_sessions.expire().await;
    net.handshake(A, 100).await;
    net.perform_pingpong_test(110, 20).await;

    // B reloads and handshakes. The vendored side replaces its session.
    net.clear_session(B).await;
    net.handshake(B, 200).await;
    net.perform_pingpong_test(210, 20).await;
}

/// B's frame is in flight when the vendored side re-handshakes. The vendored side decrypts it
/// after the handshake, fails, and drops it without telling B. The new session survives.
#[tokio::test(start_paused = true)]
async fn interop_rehandshake_inflight() {
    let mut net = Net::start().await;
    net.handshake(A, 1).await;
    net.perform_pingpong_test(10, 5).await;

    let inflight = net.send(B, 50);
    inflight.await.unwrap().unwrap();

    net.a_sessions.expire().await;
    let rehandshake = net.send(A, 60);
    net.pump(&[
        (B, "HandshakeStart"),
        // A's receive loop waits for A's send, which holds A's lock during the handshake.
        (A, "TransportFrame"),
        (A, "HandshakeFinish"),
        (B, "TransportFrame"),
    ])
    .await;
    rehandshake.await.unwrap().unwrap();

    assert_eq!(
        net.delivered(A),
        Vec::<u8>::new(),
        "B's in-flight frame is lost"
    );
    assert_eq!(net.delivered(B), vec![60]);
    assert!(net.a_sessions.has_session().await);
    assert!(net.b_sessions.has_session(&A.endpoint()));
    net.assert_idle().await;

    net.perform_pingpong_test(70, 5).await;
}

/// The vendored side reloads while B holds a session. B's next frame gets CryptoInvalidated
/// and is lost; B's following send handshakes.
#[tokio::test(start_paused = true)]
async fn interop_vendored_reload() {
    let mut net = Net::start().await;
    net.handshake(A, 1).await;
    net.perform_pingpong_test(10, 5).await;

    net.clear_session(A).await;
    let lost = net.send(B, 50);
    net.pump(&[(A, "TransportFrame"), (B, "CryptoInvalidated")])
        .await;
    lost.await.unwrap().unwrap();
    assert_eq!(net.delivered(A), Vec::<u8>::new());
    assert!(!net.b_sessions.has_session(&A.endpoint()));
    net.assert_idle().await;

    net.handshake(B, 60).await;
    net.perform_pingpong_test(70, 5).await;
}
