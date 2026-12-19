//! The two crypto providers, driven directly through the framework's `CryptoProvider` trait.

use crate::actor_spike::{
    crypto_provider::{
        no_encryption::NoEncryptionCryptoProvider,
        noise::{NoiseCryptoProvider, NoiseTimer, WritePurpose, snow_crypto::SnowCrypto},
    },
    traits::crypto_provider::{CryptoAction, CryptoEvent, CryptoProvider, Message, SendError},
};

#[test]
fn no_encryption_writes_and_delivers_messages_as_they_are() {
    let mut provider = NoEncryptionCryptoProvider;
    let actions = provider.handle(CryptoEvent::Send {
        id: 3,
        message: Message::new(b"hello".to_vec(), Some("topic".to_owned())),
    });
    assert_eq!(
        actions,
        vec![CryptoAction::Write {
            frame: Message::new(b"hello".to_vec(), Some("topic".to_owned())),
            tag: 3
        }]
    );
    let actions = provider.handle(CryptoEvent::WriteCompleted { tag: 3, ok: false });
    assert_eq!(
        actions,
        vec![CryptoAction::CompleteSend {
            id: 3,
            result: Err(SendError::WriteFailed)
        }]
    );
    let hi = Message::new(b"hi".to_vec(), None);
    let actions = provider.handle(CryptoEvent::Received(hi.clone()));
    assert_eq!(actions, vec![CryptoAction::Deliver(hi)]);
}

/// A send waits for the handshake. When the client stops, the send fails with `Stopped`.
#[test]
fn noise_fails_waiting_sends_on_stop() {
    let mut provider = NoiseCryptoProvider::new(SnowCrypto);
    let actions = CryptoProvider::handle(
        &mut provider,
        CryptoEvent::Send {
            id: 0,
            message: Message::new(b"hello".to_vec(), None),
        },
    );
    assert!(matches!(
        actions.as_slice(),
        [
            CryptoAction::Write {
                tag: WritePurpose::HandshakeStart(1),
                ..
            },
            CryptoAction::StartTimer {
                timer: NoiseTimer::HandshakeFinish,
                ..
            }
        ]
    ));
    let actions = CryptoProvider::handle(&mut provider, CryptoEvent::Stop);
    assert_eq!(
        actions,
        vec![
            CryptoAction::CancelTimer(NoiseTimer::HandshakeFinish),
            CryptoAction::CompleteSend {
                id: 0,
                result: Err(SendError::Stopped)
            }
        ]
    );
}
