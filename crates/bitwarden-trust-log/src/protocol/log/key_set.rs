use super::{AddKeyBody, KeyScope, KeyState, KeyType, Message, RevokeKeyBody};
use crate::protocol::{KeyId, Suite};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeySetError {
    SignerNotValid,
    SelfRevocation,
    KeyExists,
    KeyNotFound,
    UnsupportedKey,
}

/// Every key added to a trust log, including revoked keys.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct KeySet(Vec<KeyState>);

impl KeySet {
    pub(crate) fn as_slice(&self) -> &[KeyState] {
        &self.0
    }

    pub(crate) fn get(&self, key_id: &KeyId) -> Option<&KeyState> {
        self.0.iter().find(|key| key.key_id == *key_id)
    }

    /// Returns the key if it may sign the next link.
    pub(crate) fn signer(&self, key_id: &KeyId) -> Result<&KeyState, KeySetError> {
        self.get(key_id)
            .filter(|key| key.revoked.is_none())
            .filter(|key| key.key_type == KeyType::Signature && key.scope == KeyScope::Default)
            .ok_or(KeySetError::SignerNotValid)
    }

    /// Applies the message at `sequence`, signed by the key `signer`.
    pub(crate) fn apply<S: Suite>(
        &mut self,
        message: &Message,
        sequence: u64,
        signer: &KeyId,
    ) -> Result<(), KeySetError> {
        match message {
            Message::AddKey(body) => self.add::<S>(body, sequence),
            Message::RevokeKey(body) => self.revoke(body, sequence, signer),
            Message::Application { .. } => Ok(()),
        }
    }

    pub(crate) fn add<S: Suite>(
        &mut self,
        body: &AddKeyBody,
        sequence: u64,
    ) -> Result<(), KeySetError> {
        let algorithm = match body.key_type {
            KeyType::Signature => S::SIGNATURE_ALGORITHM,
            KeyType::PublicKeyEncryption => S::ENCRYPTION_ALGORITHM,
        };
        if body.algorithm != algorithm {
            return Err(KeySetError::UnsupportedKey);
        }

        // Matching on the thumbprint keeps a revoked key from returning under a new id.
        let exists = self
            .0
            .iter()
            .any(|key| key.key_id == body.key_id || key.thumbprint == body.thumbprint);
        if exists {
            return Err(KeySetError::KeyExists);
        }

        self.0.push(KeyState {
            key_id: body.key_id,
            thumbprint: body.thumbprint,
            key_type: body.key_type,
            algorithm: body.algorithm,
            scope: body.scope,
            added_at_sequence: sequence,
            revoked: None,
        });
        Ok(())
    }

    // The signer stays valid, so the log always keeps a key that can sign.
    fn revoke(
        &mut self,
        body: &RevokeKeyBody,
        sequence: u64,
        signer: &KeyId,
    ) -> Result<(), KeySetError> {
        if body.key_id == *signer {
            return Err(KeySetError::SelfRevocation);
        }

        let key = self
            .0
            .iter_mut()
            .find(|key| key.key_id == body.key_id && key.revoked.is_none())
            .ok_or(KeySetError::KeyNotFound)?;

        key.revoked = Some((sequence, body.reason));
        Ok(())
    }
}
