//! The two session protocols, driven directly through the trait.

use super::super::{
    noise_crypto::SnowCrypto,
    plaintext_session::PlaintextSession,
    session::{PeerSession, WritePurpose},
    session_protocol::{ProtocolAction, ProtocolEvent, SendError, SessionProtocol},
};

#[test]
fn plaintext_session_writes_and_delivers_payloads_as_they_are() {
    let mut session = PlaintextSession;
    let actions = session.handle(ProtocolEvent::Send {
        id: 3,
        payload: b"hello".to_vec(),
    });
    assert_eq!(
        actions,
        vec![ProtocolAction::Write {
            bytes: b"hello".to_vec(),
            tag: 3
        }]
    );
    let actions = session.handle(ProtocolEvent::WriteCompleted { tag: 3, ok: false });
    assert_eq!(
        actions,
        vec![ProtocolAction::CompleteSend {
            id: 3,
            result: Err(SendError::WriteFailed)
        }]
    );
    let actions = session.handle(ProtocolEvent::Received(b"hi".to_vec()));
    assert_eq!(actions, vec![ProtocolAction::Deliver(b"hi".to_vec())]);
}

/// A send waits for the handshake. When the client stops, the send fails with `Stopped`.
#[test]
fn noise_session_fails_waiting_sends_on_stop() {
    let mut session = PeerSession::new(SnowCrypto);
    let actions = SessionProtocol::handle(
        &mut session,
        ProtocolEvent::Send {
            id: 0,
            payload: b"hello".to_vec(),
        },
    );
    assert!(matches!(
        actions.as_slice(),
        [
            ProtocolAction::Write {
                tag: WritePurpose::HandshakeStart(1),
                ..
            },
            ProtocolAction::StartTimer(1)
        ]
    ));
    let actions = SessionProtocol::handle(&mut session, ProtocolEvent::Stop);
    assert_eq!(
        actions,
        vec![
            ProtocolAction::CancelTimer,
            ProtocolAction::CompleteSend {
                id: 0,
                result: Err(SendError::Stopped)
            }
        ]
    );
}
