//! Simultaneous handshakes between two peers, run for every frame delivery order.

use std::{sync::Arc, time::Duration};

use bitwarden_threading::cancellation_token::CancellationToken;

use super::{
    crypto_provider::{NoiseCryptoProvider, NoiseCryptoProviderState},
    scripted_network::{
        Failure, Link, Scheduler, ScriptedBackend, ScriptedNetwork, for_every_interleaving,
    },
};
use crate::{
    IpcClientImpl, IpcClientSubscription,
    endpoint::Endpoint,
    ipc_client_trait::IpcClient,
    message::OutgoingMessage,
    traits::{InMemorySessionRepository, SessionRepository},
};

/// Seeds per scenario. Each seed yields different ephemeral keys, and so a different tie-break
/// winner.
const SEEDS: std::ops::Range<u8> = 0..8;

/// Longer than every IPC timer; a receive that waits this long on the paused clock got nothing.
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(30);

/// Session repository the test can reach while a client uses it.
#[derive(Clone, Default)]
struct Sessions(Arc<InMemorySessionRepository<NoiseCryptoProviderState>>);

impl SessionRepository<NoiseCryptoProviderState> for Sessions {
    type GetError = ();
    type SaveError = ();
    type RemoveError = ();

    async fn get(&self, destination: Endpoint) -> Result<Option<NoiseCryptoProviderState>, ()> {
        self.0.get(destination).await
    }

    async fn save(
        &self,
        destination: Endpoint,
        session: NoiseCryptoProviderState,
    ) -> Result<(), ()> {
        self.0.save(destination, session).await
    }

    async fn remove(&self, destination: Endpoint) -> Result<(), ()> {
        self.0.remove(destination).await
    }
}

impl Sessions {
    /// Expires the session, so the next send re-handshakes.
    async fn expire(&self) {
        let mut session = self
            .0
            .get(Endpoint::DesktopMain)
            .await
            .expect("Get session should not fail")
            .expect("Session should exist");
        session.expire();
        self.0
            .save(Endpoint::DesktopMain, session)
            .await
            .expect("Save session should not fail");
    }
}

type Client = IpcClientImpl<NoiseCryptoProvider, ScriptedBackend, Sessions>;

/// Peer A and peer B on a scripted network.
struct Peers {
    network: ScriptedNetwork,
    a: Client,
    b: Client,
    a_sessions: Sessions,
    b_sessions: Sessions,
    a_inbox: IpcClientSubscription,
    b_inbox: IpcClientSubscription,
    stop: CancellationToken,
    next_payload: u8,
}

impl Peers {
    async fn new(a: NoiseCryptoProvider, b: NoiseCryptoProvider) -> Self {
        let (network, a_backend, b_backend) = ScriptedNetwork::new();
        let a_sessions = Sessions::default();
        let b_sessions = Sessions::default();
        let a = IpcClientImpl::new(a, a_backend, a_sessions.clone());
        let b = IpcClientImpl::new(b, b_backend, b_sessions.clone());

        let stop = CancellationToken::new();
        a.start(Some(stop.clone())).await.expect("Client A starts");
        b.start(Some(stop.clone())).await.expect("Client B starts");
        let a_inbox = a.subscribe(None).await.expect("Client A subscribes");
        let b_inbox = b.subscribe(None).await.expect("Client B subscribes");

        Self {
            network,
            a,
            b,
            a_sessions,
            b_sessions,
            a_inbox,
            b_inbox,
            stop,
            next_payload: 0,
        }
    }

    fn payload(&mut self) -> u8 {
        self.next_payload += 1;
        self.next_payload
    }

    /// Both peers send at once, delivering frames in the order `scheduler` picks. Send results
    /// are ignored: a released peer's send times out when it loses the collision.
    async fn send_at_once(&mut self, scheduler: &Scheduler) {
        let a = self.a.clone();
        let b = self.b.clone();
        let a_payload = self.payload();
        let b_payload = self.payload();
        let a_send = tokio::spawn(async move { a.send(message(a_payload)).await });
        let b_send = tokio::spawn(async move { b.send(message(b_payload)).await });

        self.network.run(scheduler).await;
        let _ = a_send.await;
        let _ = b_send.await;
    }

    /// Sends one message on `link` and returns whether the other peer received it.
    async fn delivers(&mut self, link: Link) -> bool {
        let payload = self.payload();
        let (sender, inbox) = match link {
            Link::AToB => (self.a.clone(), &mut self.b_inbox),
            Link::BToA => (self.b.clone(), &mut self.a_inbox),
        };
        let send = tokio::spawn(async move { sender.send(message(payload)).await });

        self.network.run(&Scheduler::default()).await;
        let _ = send.await;

        while let Ok(Ok(received)) =
            tokio::time::timeout(RECEIVE_TIMEOUT, inbox.receive(None)).await
        {
            if received.payload == [payload] {
                return true;
            }
        }
        false
    }

    /// Returns whether messages reach the other peer in both directions.
    async fn connected(&mut self) -> bool {
        self.delivers(Link::AToB).await && self.delivers(Link::BToA).await
    }
}

impl Drop for Peers {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn message(payload: u8) -> OutgoingMessage {
    OutgoingMessage {
        payload: vec![payload],
        destination: Endpoint::DesktopMain,
        topic: None,
    }
}

/// Creates the provider for each peer.
type Provider = fn() -> NoiseCryptoProvider;

/// Both peers start their first handshake at once, then exchange messages.
async fn first_handshake_at_once(a: Provider, b: Provider) -> Vec<Failure> {
    for_every_interleaving(SEEDS, |scheduler| async move {
        let mut peers = Peers::new(a(), b()).await;
        peers.send_at_once(&scheduler).await;
        peers.connected().await
    })
    .await
}

/// Both peers' sessions expire together, as both stamp the handshake time when it completes. Both
/// then send (e.g. the shared-unlock sync every 5s), so both re-handshake at once.
async fn rehandshake_at_once(a: Provider, b: Provider) -> Vec<Failure> {
    for_every_interleaving(SEEDS, |scheduler| async move {
        let mut peers = Peers::new(a(), b()).await;
        assert!(peers.connected().await, "Initial handshake connects");

        peers.a_sessions.expire().await;
        peers.b_sessions.expire().await;
        peers.send_at_once(&scheduler).await;
        peers.connected().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn connects_after_simultaneous_first_handshake() {
    let failures =
        first_handshake_at_once(NoiseCryptoProvider::new, NoiseCryptoProvider::new).await;
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(start_paused = true)]
async fn connects_after_simultaneous_rehandshake() {
    let failures = rehandshake_at_once(NoiseCryptoProvider::new, NoiseCryptoProvider::new).await;
    assert!(failures.is_empty(), "{failures:#?}");
}

#[tokio::test(start_paused = true)]
async fn connects_after_one_sided_rehandshake() {
    let failures = for_every_interleaving(SEEDS, |scheduler| async move {
        let mut peers = Peers::new(NoiseCryptoProvider::new(), NoiseCryptoProvider::new()).await;
        assert!(peers.connected().await, "Initial handshake connects");

        peers.a_sessions.expire().await;
        peers.b_sessions.expire().await;
        let a = peers.a.clone();
        let send = tokio::spawn(async move { a.send(message(u8::MAX)).await });
        peers.network.run(&scheduler).await;
        let _ = send.await;
        peers.connected().await
    })
    .await;
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Released peers lose the connection after a simultaneous handshake. Shows the scenarios reach
/// the collision.
#[tokio::test(start_paused = true)]
async fn released_peers_disconnect_after_simultaneous_handshake() {
    assert!(
        !first_handshake_at_once(NoiseCryptoProvider::released, NoiseCryptoProvider::released)
            .await
            .is_empty()
    );
    assert!(
        !rehandshake_at_once(NoiseCryptoProvider::released, NoiseCryptoProvider::released)
            .await
            .is_empty()
    );
}

/// A current peer stays connected to a released peer after a simultaneous handshake, whichever
/// side runs which version.
#[tokio::test(start_paused = true)]
async fn connects_with_released_peer_after_simultaneous_handshake() {
    let current = NoiseCryptoProvider::new as Provider;
    let released = NoiseCryptoProvider::released as Provider;
    for (a, b) in [(current, released), (released, current)] {
        let failures = first_handshake_at_once(a, b).await;
        assert!(failures.is_empty(), "{failures:#?}");
        let failures = rehandshake_at_once(a, b).await;
        assert!(failures.is_empty(), "{failures:#?}");
    }
}
