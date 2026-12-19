//! Two peer tasks connected by channels. Each test body is generic over the crypto provider and
//! runs once with Noise and once without encryption: the per-peer task is the same code for both.

use super::harness::peer_tasks::connected_pair;
use crate::actor_spike::{
    crypto_provider::{
        no_encryption::NoEncryptionCryptoProvider,
        noise::{NoiseCryptoProvider, snow_crypto::SnowCrypto},
    },
    traits::crypto_provider::CryptoProvider,
};

fn noise() -> NoiseCryptoProvider<SnowCrypto> {
    NoiseCryptoProvider::new(SnowCrypto)
}

fn no_encryption() -> NoEncryptionCryptoProvider {
    NoEncryptionCryptoProvider
}

async fn deliver_both_ways<Crypto>(new_provider: fn() -> Crypto)
where
    Crypto: CryptoProvider + Send + 'static,
    Crypto::WriteTag: Send,
    Crypto::Timer: Send + 'static,
{
    let (mut a, mut b) = connected_pair(new_provider);
    a.send(b"ping").await.expect("ping sent");
    assert_eq!(b.next_delivered().await, b"ping");
    b.send(b"pong").await.expect("pong sent");
    assert_eq!(a.next_delivered().await, b"pong");
}

async fn deliver_first_sends_made_at_the_same_time<Crypto>(new_provider: fn() -> Crypto)
where
    Crypto: CryptoProvider + Send + 'static,
    Crypto::WriteTag: Send,
    Crypto::Timer: Send + 'static,
{
    let (mut a, mut b) = connected_pair(new_provider);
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
async fn no_encryption_peer_tasks_deliver_both_ways() {
    deliver_both_ways(no_encryption).await;
}

#[tokio::test]
async fn noise_peer_tasks_deliver_first_sends_made_at_the_same_time() {
    deliver_first_sends_made_at_the_same_time(noise).await;
}

#[tokio::test]
async fn no_encryption_peer_tasks_deliver_first_sends_made_at_the_same_time() {
    deliver_first_sends_made_at_the_same_time(no_encryption).await;
}
