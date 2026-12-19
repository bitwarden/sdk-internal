//! A [`SessionProtocol`] without encryption, like `NoEncryptionCryptoProvider`: no handshake, and
//! a frame on the wire is the payload as it is.

use super::session_protocol::{ProtocolAction, ProtocolEvent, SendError, SendId, SessionProtocol};

#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub(crate) struct PlaintextSession;

impl SessionProtocol for PlaintextSession {
    /// The send that the write carries.
    type WriteTag = SendId;
    /// The session never starts a timer.
    type TimerTag = std::convert::Infallible;

    fn handle(
        &mut self,
        event: ProtocolEvent<SendId, Self::TimerTag>,
    ) -> Vec<ProtocolAction<SendId, Self::TimerTag>> {
        match event {
            ProtocolEvent::Send { id, payload } => vec![ProtocolAction::Write {
                bytes: payload,
                tag: id,
            }],
            ProtocolEvent::Received(bytes) => vec![ProtocolAction::Deliver(bytes)],
            ProtocolEvent::WriteCompleted { tag, ok } => vec![ProtocolAction::CompleteSend {
                id: tag,
                result: if ok {
                    Ok(())
                } else {
                    Err(SendError::WriteFailed)
                },
            }],
            ProtocolEvent::TimerFired(never) => match never {},
            // No send waits: each one is written at once.
            ProtocolEvent::Stop => Vec::new(),
        }
    }
}
