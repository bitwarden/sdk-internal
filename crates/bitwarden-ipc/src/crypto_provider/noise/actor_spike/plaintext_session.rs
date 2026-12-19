//! A [`SessionProtocol`] without encryption, like `NoEncryptionCryptoProvider`: no handshake, and
//! a frame on the wire is the message as it is.

use super::session_protocol::{ProtocolAction, ProtocolEvent, SendError, SendId, SessionProtocol};

#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub(crate) struct PlaintextSession;

impl SessionProtocol for PlaintextSession {
    /// The send that the write carries.
    type WriteTag = SendId;
    /// The session never starts a timer.
    type TimerTag = std::convert::Infallible;

    fn max_payload_len(&self) -> usize {
        usize::MAX
    }

    fn handle(
        &mut self,
        event: ProtocolEvent<SendId, Self::TimerTag>,
    ) -> Vec<ProtocolAction<SendId, Self::TimerTag>> {
        match event {
            ProtocolEvent::Send { id, message } => vec![ProtocolAction::Write {
                frame: message,
                tag: id,
            }],
            ProtocolEvent::Received(frame) => vec![ProtocolAction::Deliver(frame)],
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
