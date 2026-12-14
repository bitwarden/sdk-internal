//! Fingerprints of entity public keys.

use bitwarden_crypto::{CryptoError, PublicKey, fingerprint};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The kind of entity that owns a public key.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum FingerprintEntityType {
    /// A user's account key.
    User,
    /// An organization's key.
    Organization,
}

/// The fingerprint phrase of an entity's public key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct Fingerprint {
    /// The id of the user or organization. The phrase is derived from it and the public key.
    pub entity_id: Uuid,
    /// The kind of entity that `entity_id` identifies.
    pub entity_type: FingerprintEntityType,
    /// Five words from the EFF long word list, joined with `-`.
    pub fingerprint_text: String,
}

impl Fingerprint {
    /// Derives the fingerprint of `public_key` for the entity.
    pub fn derive(
        entity_type: FingerprintEntityType,
        entity_id: Uuid,
        public_key: &PublicKey,
    ) -> Result<Self, CryptoError> {
        let fingerprint_text = fingerprint(&entity_id.to_string(), &public_key.to_der()?)?;

        Ok(Self {
            entity_id,
            entity_type,
            fingerprint_text,
        })
    }

    /// Returns `true` if this fingerprint names the entity and matches `public_key`.
    pub(crate) fn matches(
        &self,
        entity_type: FingerprintEntityType,
        entity_id: Uuid,
        public_key: &PublicKey,
    ) -> bool {
        if self.entity_type != entity_type || self.entity_id != entity_id {
            return false;
        }

        Self::derive(entity_type, entity_id, public_key)
            .is_ok_and(|derived| derived.fingerprint_text == self.fingerprint_text)
    }
}

/// How the caller trusts a public key the server supplied.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum FingerprintTrust {
    /// The user compared and confirmed this fingerprint.
    #[serde(rename_all = "camelCase")]
    ManuallyTrusted {
        /// The fingerprint the user confirmed.
        fingerprint: Fingerprint,
    },
    /// Not verified. Only for flows without a user to compare, such as auto-confirm.
    Untrusted,
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{PrivateKey, PublicKeyEncryptionAlgorithm};

    use super::*;

    const ORGANIZATION_ID: &str = "0790758b-61d1-4a4d-9839-bf6e51bdf1f0";

    fn public_key() -> PublicKey {
        PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1).to_public_key()
    }

    #[test]
    fn matches_the_derived_fingerprint() {
        let key = public_key();
        let id = Uuid::parse_str(ORGANIZATION_ID).unwrap();
        let fingerprint = Fingerprint::derive(FingerprintEntityType::User, id, &key).unwrap();

        assert!(fingerprint.matches(FingerprintEntityType::User, id, &key));
    }

    #[test]
    fn rejects_another_key() {
        let id = Uuid::parse_str(ORGANIZATION_ID).unwrap();
        let fingerprint =
            Fingerprint::derive(FingerprintEntityType::User, id, &public_key()).unwrap();

        assert!(!fingerprint.matches(FingerprintEntityType::User, id, &public_key()));
    }

    #[test]
    fn rejects_another_entity_id() {
        let key = public_key();
        let id = Uuid::parse_str(ORGANIZATION_ID).unwrap();
        let fingerprint = Fingerprint::derive(FingerprintEntityType::User, id, &key).unwrap();

        assert!(!fingerprint.matches(FingerprintEntityType::User, Uuid::new_v4(), &key));
    }

    #[test]
    fn rejects_another_entity_type() {
        let key = public_key();
        let id = Uuid::parse_str(ORGANIZATION_ID).unwrap();
        let fingerprint = Fingerprint::derive(FingerprintEntityType::User, id, &key).unwrap();

        assert!(!fingerprint.matches(FingerprintEntityType::Organization, id, &key));
    }
}
