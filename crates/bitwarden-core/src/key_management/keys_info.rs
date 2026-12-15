//! Describes the user's keys held in the key store: their algorithm and key ID. Contains no key
//! material.

use bitwarden_crypto::{
    KeyId, KeyStoreContext, PublicKeyEncryptionAlgorithm, SignatureAlgorithm, SymmetricKeyAlgorithm,
};
use bitwarden_error::bitwarden_error;
use serde::{Deserialize, Serialize};

use crate::key_management::{KeySlotIds, PrivateKeySlotId, SigningKeySlotId, SymmetricKeySlotId};

/// The algorithm of a key.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[bitwarden_ffi::wasm_record]
pub enum KeyInfoAlgorithm {
    /// AES-256-CBC with HMAC-SHA256. V1 symmetric key.
    Aes256CbcHmac,
    /// XChaCha20-Poly1305.
    XChaCha20Poly1305,
    /// AES-256-GCM.
    Aes256Gcm,
    /// Extended-nonce AES-256-GCM. V2 symmetric key.
    XAes256Gcm,
    /// RSA-OAEP with SHA-1.
    RsaOaepSha1,
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
}

impl From<SymmetricKeyAlgorithm> for KeyInfoAlgorithm {
    fn from(algorithm: SymmetricKeyAlgorithm) -> Self {
        match algorithm {
            SymmetricKeyAlgorithm::Aes256CbcHmac => KeyInfoAlgorithm::Aes256CbcHmac,
            SymmetricKeyAlgorithm::XChaCha20Poly1305 => KeyInfoAlgorithm::XChaCha20Poly1305,
            SymmetricKeyAlgorithm::Aes256Gcm => KeyInfoAlgorithm::Aes256Gcm,
            SymmetricKeyAlgorithm::XAes256Gcm => KeyInfoAlgorithm::XAes256Gcm,
        }
    }
}

impl From<PublicKeyEncryptionAlgorithm> for KeyInfoAlgorithm {
    fn from(algorithm: PublicKeyEncryptionAlgorithm) -> Self {
        match algorithm {
            PublicKeyEncryptionAlgorithm::RsaOaepSha1 => KeyInfoAlgorithm::RsaOaepSha1,
        }
    }
}

impl From<SignatureAlgorithm> for KeyInfoAlgorithm {
    fn from(algorithm: SignatureAlgorithm) -> Self {
        match algorithm {
            SignatureAlgorithm::MlDsa44 => KeyInfoAlgorithm::MlDsa44,
        }
    }
}

/// A key's algorithm and ID.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct KeyInfoResponse {
    /// The key's algorithm.
    pub algorithm: KeyInfoAlgorithm,
    /// The hex-encoded key ID. `None` for key types without an ID, such as RSA keys.
    pub key_id: Option<String>,
}

/// The active user's keys.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct UserKeysInfoResponse {
    /// The user key.
    pub user_key: KeyInfoResponse,
    /// The user's private key. `None` when the account has none.
    pub private_key: Option<KeyInfoResponse>,
    /// The user's signing key. `None` for V1 accounts.
    pub signing_key: Option<KeyInfoResponse>,
}

/// Errors returned when describing keys.
#[bitwarden_error(flat)]
#[derive(Debug, thiserror::Error)]
pub enum KeysInfoError {
    /// The user key is not in the key store, e.g. because the client is locked.
    #[error("The key is not available")]
    MissingKey,
}

/// Returns the algorithm and key ID of each of the active user's keys.
pub(super) fn user_keys_info(
    ctx: &KeyStoreContext<KeySlotIds>,
) -> Result<UserKeysInfoResponse, KeysInfoError> {
    let user_key = symmetric_key_info(ctx, SymmetricKeySlotId::User)?;
    let private_key = private_key_info(ctx, PrivateKeySlotId::UserPrivateKey);

    // Only V2 accounts hold a signing key.
    let signing_key = ctx
        .has_signing_key(SigningKeySlotId::UserSigningKey)
        .then(|| signing_key_info(ctx, SigningKeySlotId::UserSigningKey))
        .flatten();

    Ok(UserKeysInfoResponse {
        user_key,
        private_key,
        signing_key,
    })
}

fn symmetric_key_info(
    ctx: &KeyStoreContext<KeySlotIds>,
    slot: SymmetricKeySlotId,
) -> Result<KeyInfoResponse, KeysInfoError> {
    let algorithm = ctx
        .get_symmetric_key_algorithm(slot)
        .map_err(|_| KeysInfoError::MissingKey)?;

    Ok(KeyInfoResponse {
        algorithm: algorithm.into(),
        key_id: ctx
            .get_symmetric_key_id(slot)
            .as_ref()
            .map(KeyId::to_string),
    })
}

/// RSA keys carry no key ID.
fn private_key_info(
    ctx: &KeyStoreContext<KeySlotIds>,
    slot: PrivateKeySlotId,
) -> Option<KeyInfoResponse> {
    let algorithm = ctx.get_private_key_algorithm(slot).ok()?;

    Some(KeyInfoResponse {
        algorithm: algorithm.into(),
        key_id: None,
    })
}

fn signing_key_info(
    ctx: &KeyStoreContext<KeySlotIds>,
    slot: SigningKeySlotId,
) -> Option<KeyInfoResponse> {
    let algorithm = ctx.get_verifying_key(slot).ok()?.algorithm();
    let key_id = ctx.get_signing_key_id(slot).ok()?;

    Some(KeyInfoResponse {
        algorithm: algorithm.into(),
        key_id: Some(key_id.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use crate::{
        Client,
        client::test_accounts::{test_bitwarden_com_account, test_bitwarden_com_account_v2},
        key_management::keys_info::{KeyInfoAlgorithm, KeysInfoError},
    };

    #[tokio::test]
    async fn test_user_keys_info_v1() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;

        let info = client.crypto().user_keys_info().unwrap();

        assert_eq!(info.user_key.algorithm, KeyInfoAlgorithm::Aes256CbcHmac);
        assert!(info.user_key.key_id.is_some());
        let private_key = info.private_key.unwrap();
        assert_eq!(private_key.algorithm, KeyInfoAlgorithm::RsaOaepSha1);
        assert_eq!(private_key.key_id, None);
        assert_eq!(info.signing_key, None);
    }

    #[tokio::test]
    async fn test_user_keys_info_v2() {
        let client = Client::init_test_account(test_bitwarden_com_account_v2()).await;

        let info = client.crypto().user_keys_info().unwrap();

        assert_ne!(info.user_key.algorithm, KeyInfoAlgorithm::Aes256CbcHmac);
        assert!(info.user_key.key_id.is_some());
        assert_eq!(
            info.private_key.unwrap().algorithm,
            KeyInfoAlgorithm::RsaOaepSha1
        );
        let signing_key = info.signing_key.unwrap();
        assert_eq!(signing_key.algorithm, KeyInfoAlgorithm::MlDsa44);
        assert!(signing_key.key_id.is_some());
    }

    #[test]
    fn test_user_keys_info_locked() {
        let client = Client::new(None);

        assert!(matches!(
            client.crypto().user_keys_info(),
            Err(KeysInfoError::MissingKey)
        ));
    }
}
