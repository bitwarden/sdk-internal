//! Tests that drive one provider directly through a [`TestCommunicationBackend`].

use std::{collections::HashMap, time::Duration};

use crate::{
    crypto_provider::noise::{
        crypto_provider::{Frame, NoiseCryptoProvider},
        handshake::{CipherSuite, HandshakeFinishMessage, HandshakeInitiator},
    },
    endpoint::{Endpoint, Source},
    message::{IncomingMessage, OutgoingMessage},
    traits::{
        CommunicationBackend, CryptoProvider, InMemorySessionRepository, TestCommunicationBackend,
    },
};

fn incoming(frame: Frame, source: Source) -> IncomingMessage {
    IncomingMessage {
        payload: frame.to_cbor(),
        destination: Endpoint::DesktopRenderer,
        source,
        topic: None,
    }
}

fn frames(outgoing: &[OutgoingMessage]) -> Vec<&'static str> {
    outgoing
        .iter()
        .map(|m| match Frame::from_cbor(&m.payload) {
            Ok(Frame::HandshakeStart(_)) => "HandshakeStart",
            Ok(Frame::HandshakeFinish(_)) => "HandshakeFinish",
            Ok(Frame::TransportFrame(_)) => "TransportFrame",
            Ok(Frame::CryptoInvalidated) => "CryptoInvalidated",
            Err(()) => "malformed",
        })
        .collect()
}

/// A duplicated (replayed) transport frame is discarded; it does not tear down a valid session.
#[tokio::test]
async fn replay_keeps_session() {
    let backend = TestCommunicationBackend::new();
    let sessions = InMemorySessionRepository::new(HashMap::new());
    let provider = NoiseCryptoProvider::new();
    let probe = provider.probe();
    let receiver = backend.subscribe().await;

    // Handshake: the peer (DesktopMain) initiates, the provider responds.
    let mut initiator = HandshakeInitiator::new(&CipherSuite::default());
    let start = initiator.write_start_message().unwrap();
    backend.push_incoming(incoming(Frame::HandshakeStart(start), Source::DesktopMain));
    let _ = tokio::time::timeout(
        Duration::from_millis(50),
        provider.receive(&receiver, &backend, &sessions),
    )
    .await;
    let finish = match Frame::from_cbor(&backend.drain_outgoing().await[0].payload) {
        Ok(Frame::HandshakeFinish(f)) => f,
        _ => panic!("expected HandshakeFinish"),
    };
    initiator.read_response_message(&finish).unwrap();
    let mut peer = initiator.into_transport();

    // A valid frame, delivered twice.
    let frame = peer.send(vec![1].into()).unwrap();
    for _ in 0..2 {
        backend.push_incoming(incoming(
            Frame::TransportFrame(frame.clone()),
            Source::DesktopMain,
        ));
    }
    let first = provider
        .receive(&receiver, &backend, &sessions)
        .await
        .unwrap();
    assert_eq!(first.payload, vec![1], "trigger: first copy decrypts");
    let _ = tokio::time::timeout(
        Duration::from_millis(50),
        provider.receive(&receiver, &backend, &sessions),
    )
    .await;

    assert!(
        probe.has_session(&Endpoint::DesktopMain),
        "a replayed frame must not drop the session"
    );
    assert_eq!(
        frames(&backend.outgoing().await),
        Vec::<&str>::new(),
        "a replayed frame must not invalidate the peer"
    );

    // The peer's next frame still decrypts.
    let next = peer.send(vec![2].into()).unwrap();
    backend.push_incoming(incoming(Frame::TransportFrame(next), Source::DesktopMain));
    let delivered = tokio::time::timeout(
        Duration::from_millis(50),
        provider.receive(&receiver, &backend, &sessions),
    )
    .await;
    assert!(
        matches!(delivered, Ok(Ok(ref m)) if m.payload == vec![2]),
        "next frame on the session must be delivered"
    );
}

/// A pending handshake with one peer does not delay responding to another peer's handshake.
/// The other peer would time out after `HANDSHAKE_TIMEOUT` (1s).
#[tokio::test]
async fn handshake_no_peer_stall() {
    let backend = TestCommunicationBackend::new();
    let sessions = InMemorySessionRepository::new(HashMap::new());
    let provider = NoiseCryptoProvider::new();
    let receiver = backend.subscribe().await;

    // Handshake with DesktopRenderer that never gets an answer.
    let send = provider.send(
        &backend,
        &sessions,
        OutgoingMessage {
            payload: vec![1],
            destination: Endpoint::DesktopRenderer,
            topic: None,
        },
    );

    // DesktopMain starts a handshake meanwhile.
    let respond = async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            frames(&backend.outgoing().await),
            vec!["HandshakeStart"],
            "trigger: own handshake is pending"
        );

        let mut initiator = HandshakeInitiator::new(&CipherSuite::default());
        let start = initiator.write_start_message().unwrap();
        backend.push_incoming(incoming(Frame::HandshakeStart(start), Source::DesktopMain));
        let _ = tokio::time::timeout(
            Duration::from_millis(500),
            provider.receive(&receiver, &backend, &sessions),
        )
        .await;

        frames(&backend.outgoing().await)
    };

    let (_, sent) = tokio::join!(send, respond);
    assert_eq!(
        sent,
        vec!["HandshakeStart", "HandshakeFinish"],
        "DesktopMain's handshake must be answered within 500ms"
    );
}

/// A send cancelled during its handshake leaves no pending state behind. The peer's next
/// HandshakeStart is answered with a HandshakeFinish.
#[tokio::test]
async fn cancelled_send_cleans_up() {
    let backend = TestCommunicationBackend::new();
    let sessions = InMemorySessionRepository::new(HashMap::new());
    let provider = NoiseCryptoProvider::new();
    let receiver = backend.subscribe().await;

    // Cancel a send while its handshake waits for the HandshakeFinish.
    let _ = tokio::time::timeout(
        Duration::from_millis(20),
        provider.send(
            &backend,
            &sessions,
            OutgoingMessage {
                payload: vec![1],
                destination: Endpoint::DesktopMain,
                topic: None,
            },
        ),
    )
    .await;
    assert_eq!(
        frames(&backend.drain_outgoing().await),
        vec!["HandshakeStart"],
        "trigger: handshake was in flight when cancelled"
    );

    // Later, the peer handshakes.
    let mut initiator = HandshakeInitiator::new(&CipherSuite::default());
    let start = initiator.write_start_message().unwrap();
    backend.push_incoming(incoming(Frame::HandshakeStart(start), Source::DesktopMain));
    let _ = tokio::time::timeout(
        Duration::from_millis(50),
        provider.receive(&receiver, &backend, &sessions),
    )
    .await;

    assert_eq!(
        frames(&backend.outgoing().await),
        vec!["HandshakeFinish"],
        "peer's handshake must be answered"
    );
}

/// Frames from DesktopMain that reset its session do not touch the session with
/// DesktopRenderer.
#[tokio::test]
async fn reset_by_one_peer_keeps_other_peer() {
    let backend = TestCommunicationBackend::new();
    let sessions = InMemorySessionRepository::new(HashMap::new());
    let provider = NoiseCryptoProvider::new();
    let probe = provider.probe();
    let receiver = backend.subscribe().await;

    // Both peers handshake as initiator; the provider responds to each.
    let handshake = async |source: Source| {
        let mut initiator = HandshakeInitiator::new(&CipherSuite::default());
        let start = initiator.write_start_message().unwrap();
        backend.push_incoming(incoming(Frame::HandshakeStart(start), source));
        let _ = tokio::time::timeout(
            Duration::from_millis(50),
            provider.receive(&receiver, &backend, &sessions),
        )
        .await;
        let finish = match Frame::from_cbor(&backend.drain_outgoing().await[0].payload) {
            Ok(Frame::HandshakeFinish(f)) => f,
            _ => panic!("expected HandshakeFinish"),
        };
        initiator.read_response_message(&finish).unwrap();
        initiator.into_transport()
    };
    let mut main = handshake(Source::DesktopMain).await;
    let mut renderer = handshake(Source::DesktopRenderer).await;
    assert!(probe.has_session(&Endpoint::DesktopMain), "trigger");
    assert!(probe.has_session(&Endpoint::DesktopRenderer), "trigger");

    // DesktopMain sends a frame that does not decrypt, an unexpected Finish, and an invalidation.
    let mut forged = main.send(vec![1].into()).unwrap();
    forged.payload = vec![0; forged.payload.len()].into();
    for frame in [
        Frame::TransportFrame(forged),
        Frame::HandshakeFinish(HandshakeFinishMessage {
            noise_frame: vec![0; 48],
        }),
        Frame::CryptoInvalidated,
    ] {
        backend.push_incoming(incoming(frame, Source::DesktopMain));
        let _ = tokio::time::timeout(
            Duration::from_millis(50),
            provider.receive(&receiver, &backend, &sessions),
        )
        .await;
    }
    assert!(
        !probe.has_session(&Endpoint::DesktopMain),
        "trigger: DesktopMain's session is reset"
    );

    assert!(
        probe.has_session(&Endpoint::DesktopRenderer),
        "DesktopRenderer's session must be kept"
    );
    let next = renderer.send(vec![2].into()).unwrap();
    backend.push_incoming(incoming(
        Frame::TransportFrame(next),
        Source::DesktopRenderer,
    ));
    let delivered = tokio::time::timeout(
        Duration::from_millis(50),
        provider.receive(&receiver, &backend, &sessions),
    )
    .await;
    assert!(
        matches!(delivered, Ok(Ok(ref m)) if m.payload == vec![2]),
        "DesktopRenderer's next frame must be delivered"
    );
}
