//! The Noise crypto provider with the real keys: two providers, and one against the crate's
//! current `NoiseCryptoProvider`, over the CBOR encoding of the wire frames.

use super::harness::snow_peer::{SnowPeer, exchange_frames};

#[test]
fn noise_providers_with_real_keys_deliver_both_ways() {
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
fn noise_providers_with_real_keys_settle_simultaneous_handshakes_on_one() {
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

/// Wire compatibility: the spike's provider as initiator against the crate's current
/// `NoiseCryptoProvider` as
/// responder, over the same CBOR frames.
#[tokio::test]
async fn noise_provider_with_real_keys_talks_to_the_current_noise_crypto_provider() {
    use std::{collections::HashMap, time::Duration};

    use crate::{
        crypto_provider::noise::crypto_provider::NoiseCryptoProvider as CurrentNoiseCryptoProvider,
        endpoint::{Endpoint, Source},
        message::{IncomingMessage, OutgoingMessage},
        traits::{
            CommunicationBackend, CryptoProvider, InMemorySessionRepository,
            TestCommunicationBackend,
        },
    };

    let backend = TestCommunicationBackend::new();
    let sessions = InMemorySessionRepository::new(HashMap::new());
    let provider = CurrentNoiseCryptoProvider::new();
    let receiver = backend.subscribe().await;
    let push_to_provider = |bytes: Vec<u8>| {
        backend.push_incoming(IncomingMessage {
            payload: bytes,
            destination: Endpoint::DesktopMain,
            source: Source::DesktopMain,
            topic: None,
        })
    };

    // The spike's provider sends first, so it starts the handshake.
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

    // The other way: the current provider encrypts, the spike's provider decrypts.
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
