//! [`NoEncryptionCryptoProvider`]: a [`CryptoProvider`] without encryption, like the crate's
//! `NoEncryptionCryptoProvider`. There is no handshake, and a frame on the wire is the message as
//! it is.

use crate::actor_spike::traits::crypto_provider::{
    CryptoAction, CryptoEvent, CryptoProvider, SendError, SendId,
};

#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub(crate) struct NoEncryptionCryptoProvider;

impl CryptoProvider for NoEncryptionCryptoProvider {
    /// The send that the write carries.
    type WriteTag = SendId;
    /// The provider never starts a timer.
    type Timer = std::convert::Infallible;

    fn max_payload_len(&self) -> usize {
        usize::MAX
    }

    fn handle(
        &mut self,
        event: CryptoEvent<SendId, Self::Timer>,
    ) -> Vec<CryptoAction<SendId, Self::Timer>> {
        match event {
            CryptoEvent::Send { id, message } => vec![CryptoAction::Write {
                frame: message,
                tag: id,
            }],
            CryptoEvent::Received(frame) => vec![CryptoAction::Deliver(frame)],
            CryptoEvent::WriteCompleted { tag, ok } => vec![CryptoAction::CompleteSend {
                id: tag,
                result: if ok {
                    Ok(())
                } else {
                    Err(SendError::WriteFailed)
                },
            }],
            CryptoEvent::TimerFired(never) => match never {},
            // No send waits: each one is written at once.
            CryptoEvent::Stop => Vec::new(),
        }
    }
}
