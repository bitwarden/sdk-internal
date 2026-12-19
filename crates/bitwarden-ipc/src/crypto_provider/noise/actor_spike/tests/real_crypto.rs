//! The session with the real snow crypto, over the CBOR encoding of the wire frames.

use std::collections::VecDeque;

use super::super::{
    noise_crypto::{SnowCrypto, from_wire, to_wire},
    session::{Action, Event, PeerSession, SessionState},
    session_protocol::SendId,
};
use crate::crypto_provider::noise::crypto_provider::Frame as WireFrame;

/// One peer with the real crypto and no peer task. Every write succeeds at once, and its CBOR
/// bytes wait in `written` until [`exchange_frames`] moves them.
struct SnowPeer {
    session: PeerSession<SnowCrypto>,
    delivered: Vec<Vec<u8>>,
    /// The id of each completed send, and whether it succeeded.
    send_results: Vec<(SendId, bool)>,
    written: VecDeque<Vec<u8>>,
}

impl SnowPeer {
    fn new() -> Self {
        Self {
            session: PeerSession::new(SnowCrypto),
            delivered: Vec::new(),
            send_results: Vec::new(),
            written: VecDeque::new(),
        }
    }

    fn send(&mut self, id: SendId, plaintext: &[u8]) {
        self.handle(Event::Send {
            id,
            plaintext: plaintext.to_vec(),
        });
    }

    fn receive(&mut self, bytes: &[u8]) {
        let frame = WireFrame::from_cbor(bytes).expect("valid CBOR");
        self.handle(Event::Received(from_wire(frame)));
    }

    /// Applies the event, then the results of the writes it caused.
    fn handle(&mut self, event: Event<SnowCrypto>) {
        let mut events = VecDeque::from([event]);
        while let Some(event) = events.pop_front() {
            for action in self.session.handle(event) {
                match action {
                    Action::Write { frame, purpose } => {
                        self.written.push_back(to_wire(frame).to_cbor());
                        events.push_back(Event::WriteCompleted { purpose, ok: true });
                    }
                    Action::Deliver(plaintext) => self.delivered.push(plaintext),
                    Action::CompleteSend { id, result } => {
                        self.send_results.push((id, result.is_ok()))
                    }
                    Action::StartHandshakeTimer(_) | Action::CancelHandshakeTimer => {}
                }
            }
        }
    }

    fn is_established(&self) -> bool {
        matches!(self.session.state, SessionState::Established { .. })
    }
}

/// Moves the frames that each peer wrote to the other peer, until no frame is left.
fn exchange_frames(a: &mut SnowPeer, b: &mut SnowPeer) {
    while !a.written.is_empty() || !b.written.is_empty() {
        while let Some(bytes) = a.written.pop_front() {
            b.receive(&bytes);
        }
        while let Some(bytes) = b.written.pop_front() {
            a.receive(&bytes);
        }
    }
}

#[test]
fn snow_sessions_deliver_both_ways() {
    let (mut a, mut b) = (SnowPeer::new(), SnowPeer::new());
    a.send(0, b"ping");
    exchange_frames(&mut a, &mut b);
    b.send(0, b"pong");
    exchange_frames(&mut a, &mut b);
    assert_eq!(b.delivered, vec![b"ping".to_vec()]);
    assert_eq!(a.delivered, vec![b"pong".to_vec()]);
    assert_eq!(a.send_results, vec![(0, true)]);
    assert_eq!(b.send_results, vec![(0, true)]);
}

/// Both peers send before either reads the other's HandshakeStart. The tie-break on the real
/// ephemeral keys leaves one initiator and one responder. The keys are random, so the test runs
/// 20 times to cover both outcomes of the tie-break.
#[test]
fn snow_sessions_settle_simultaneous_handshakes_on_one() {
    for _ in 0..20 {
        let (mut a, mut b) = (SnowPeer::new(), SnowPeer::new());
        a.send(0, b"from a");
        b.send(0, b"from b");
        exchange_frames(&mut a, &mut b);
        assert_eq!(b.delivered, vec![b"from a".to_vec()]);
        assert_eq!(a.delivered, vec![b"from b".to_vec()]);
        assert!(a.is_established());
        assert!(b.is_established());
    }
}

/// Wire compatibility: the session as initiator against the existing `NoiseCryptoProvider` as
/// responder, over the same CBOR frames.
#[tokio::test]
async fn snow_session_talks_to_noise_crypto_provider() {
    use std::{collections::HashMap, time::Duration};

    use crate::{
        crypto_provider::noise::crypto_provider::NoiseCryptoProvider,
        endpoint::{Endpoint, Source},
        message::{IncomingMessage, OutgoingMessage},
        traits::{
            CommunicationBackend, CryptoProvider, InMemorySessionRepository,
            TestCommunicationBackend,
        },
    };

    let backend = TestCommunicationBackend::new();
    let sessions = InMemorySessionRepository::new(HashMap::new());
    let provider = NoiseCryptoProvider::new();
    let receiver = backend.subscribe().await;
    let push_to_provider = |bytes: Vec<u8>| {
        backend.push_incoming(IncomingMessage {
            payload: bytes,
            destination: Endpoint::DesktopMain,
            source: Source::DesktopMain,
            topic: None,
        })
    };

    // The session sends first, so it starts the handshake.
    let mut peer = SnowPeer::new();
    peer.send(0, b"hello provider");
    push_to_provider(peer.written.pop_front().expect("HandshakeStart"));
    // The provider answers the HandshakeStart inside `receive`. There is no payload yet, so
    // `receive` keeps waiting until the timeout.
    let _ = tokio::time::timeout(
        Duration::from_millis(50),
        provider.receive(&receiver, &backend, &sessions),
    )
    .await;
    // `outgoing` lists everything the provider wrote so far: its HandshakeFinish is first.
    let finish = backend.outgoing().await.remove(0).payload;
    peer.receive(&finish);
    assert!(peer.is_established());

    // The payload that waited for the handshake, encrypted with the new keys.
    push_to_provider(peer.written.pop_front().expect("transport frame"));
    let message = tokio::time::timeout(
        Duration::from_millis(50),
        provider.receive(&receiver, &backend, &sessions),
    )
    .await
    .expect("delivered")
    .expect("decrypted");
    assert_eq!(message.payload, b"hello provider");
    assert_eq!(peer.send_results, vec![(0, true)]);

    // The other way: the provider encrypts, the session decrypts.
    provider
        .send(
            &backend,
            &sessions,
            OutgoingMessage {
                payload: b"hello session".to_vec(),
                destination: Endpoint::DesktopMain,
                topic: None,
            },
        )
        .await
        .expect("provider sends");
    // Second in `outgoing`, after the HandshakeFinish.
    let reply = backend.outgoing().await.remove(1).payload;
    peer.receive(&reply);
    assert_eq!(peer.delivered, vec![b"hello session".to_vec()]);
}
