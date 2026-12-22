//! A reference model of a trust log. It keeps the plain history and derives everything from it by
//! searching, without hashes or signatures.

use bitwarden_crypto::KeyId;
use bitwarden_trust_log::{
    KeyScope, KeyState, KeyType, Message, MessageType, TrustLog, Visibility,
};

use crate::{server::Request, world::registered_visibility};

#[derive(Default)]
pub struct Model {
    pub history: Vec<Message>,
}

impl Model {
    fn added_at(&self, key_id: &KeyId) -> Option<usize> {
        self.history
            .iter()
            .position(|message| matches!(message, Message::AddKey(body) if body.key_id == *key_id))
    }

    fn revoked_at(&self, key_id: &KeyId) -> Option<usize> {
        self.history.iter().position(
            |message| matches!(message, Message::RevokeKey(body) if body.key_id == *key_id),
        )
    }

    pub fn is_valid_at(&self, key_id: &KeyId, sequence: usize) -> bool {
        let is_added = self.added_at(key_id).is_some_and(|added| added <= sequence);
        let is_revoked = self
            .revoked_at(key_id)
            .is_some_and(|revoked| revoked <= sequence);

        is_added && !is_revoked
    }

    fn is_visible(message_type: MessageType, request: &Request, entitlement: Visibility) -> bool {
        let is_key_event = matches!(message_type, MessageType::ADD_KEY | MessageType::REVOKE_KEY);
        let is_requested = match request {
            Request::Full => true,
            Request::Sparse(types) => is_key_event || types.contains(&message_type),
        };

        is_requested && registered_visibility(message_type) <= entitlement
    }

    /// Asserts that `log` is what a reader should derive from this history.
    pub fn assert_matches(&self, log: &TrustLog, request: &Request, entitlement: Visibility) {
        assert_eq!(log.head().sequence as usize, self.history.len() - 1);

        let expected: Vec<(u64, Message)> = self
            .history
            .iter()
            .enumerate()
            .filter(|(_, message)| Self::is_visible(message.message_type(), request, entitlement))
            .map(|(sequence, message)| (sequence as u64, message.clone()))
            .collect();
        assert_eq!(log.messages(), expected);

        self.assert_keys(log.keys());
        for key in log.keys() {
            for sequence in 0..self.history.len() {
                assert_eq!(
                    log.key_at(&key.key_id, sequence as u64).is_some(),
                    self.is_valid_at(&key.key_id, sequence),
                );
            }
            assert!(
                log.key_at(&key.key_id, self.history.len() as u64).is_none(),
                "A key is not known to be valid past the head"
            );
        }
    }

    fn expected_key(&self, key_id: &KeyId) -> KeyState {
        let added_at = self.added_at(key_id).unwrap();
        let Message::AddKey(body) = &self.history[added_at] else {
            panic!("a key is added by an add_key message");
        };
        let revoked = self
            .history
            .iter()
            .zip(0..)
            .find_map(|(message, sequence)| match message {
                Message::RevokeKey(body) if body.key_id == *key_id => Some((sequence, body.reason)),
                _ => None,
            });

        KeyState {
            key_id: body.key_id.clone(),
            thumbprint: body.thumbprint.clone(),
            key_type: body.key_type,
            algorithm: body.algorithm,
            scope: body.scope,
            added_at_sequence: added_at as u64,
            revoked,
        }
    }

    fn assert_keys(&self, keys: &[KeyState]) {
        let added = self
            .history
            .iter()
            .filter(|message| matches!(message, Message::AddKey(_)))
            .count();
        assert_eq!(keys.len(), added);

        for key in keys {
            assert_eq!(*key, self.expected_key(&key.key_id));
        }

        let has_signer = keys.iter().any(is_signer);
        assert!(has_signer, "A log always keeps a valid signature key");
    }
}

fn is_signer(key: &KeyState) -> bool {
    key.key_type == KeyType::Signature && key.scope == KeyScope::Default && key.revoked.is_none()
}
