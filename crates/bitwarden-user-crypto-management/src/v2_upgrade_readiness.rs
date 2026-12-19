//! Readiness checks for the V2 user key upgrade.
//!
//! Temporary API until the V2 user upgrade moves into the SDK encrypted migrator. Exposed to
//! UniFFI only.

use bitwarden_api_api::{apis::ApiClient, models::CipherDetailsResponseModel};
use bitwarden_core::key_management::{KeySlotIds, SymmetricKeySlotId};
use bitwarden_crypto::KeyStore;
use bitwarden_error::bitwarden_error;
use bitwarden_vault::{Cipher, CipherId, CipherView};
use thiserror::Error;
use tracing::{debug, info};

use crate::{
    UserCryptoManagementClient,
    public_key_encryption_key_pair_regeneration::KeyPairRegenerationError,
};

/// Encryption version of the user key.
///
/// Temporary API until the V2 user upgrade moves into the SDK encrypted migrator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum UserKeyVersion {
    /// AES-256-CBC-HMAC-SHA256 user key. Needs the V2 upgrade.
    V1,
    /// XAES-256-GCM user key.
    V2,
}

/// Account data that blocks the V2 upgrade.
///
/// Temporary API until the V2 user upgrade moves into the SDK encrypted migrator.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum V2UpgradeBlocker {
    /// Personal ciphers with attachments that have no attachment key.
    LegacyAttachments {
        /// The affected ciphers.
        cipher_ids: Vec<CipherId>,
    },
    /// Personal ciphers that fail to decrypt.
    UndecryptableCiphers {
        /// The affected ciphers.
        cipher_ids: Vec<CipherId>,
    },
    /// The private key is missing, fails to decrypt, or does not match the public key.
    CorruptPrivateKey,
}

/// Errors returned by the V2 upgrade readiness checks.
///
/// Temporary API until the V2 user upgrade moves into the SDK encrypted migrator.
#[derive(Debug, Error)]
#[bitwarden_error(flat)]
pub enum V2UpgradeReadinessError {
    /// The user key is not in the key store, so the client is locked or not initialized.
    #[error("User key is not available in key store")]
    UserKeyNotAvailable,
    /// An API call failed.
    #[error("API call failed during V2 upgrade readiness check")]
    Api,
    /// A cryptographic operation failed.
    #[error("Cryptographic error during V2 upgrade readiness check")]
    Crypto,
}

impl From<KeyPairRegenerationError> for V2UpgradeReadinessError {
    fn from(error: KeyPairRegenerationError) -> Self {
        match error {
            KeyPairRegenerationError::UserKeyNotAvailable => Self::UserKeyNotAvailable,
            KeyPairRegenerationError::Api => Self::Api,
            KeyPairRegenerationError::Crypto => Self::Crypto,
        }
    }
}

/// Temporary API until the V2 user upgrade moves into the SDK encrypted migrator.
#[cfg_attr(feature = "uniffi", uniffi::export(async_runtime = "tokio"))]
impl UserCryptoManagementClient {
    /// Returns the version of the unlocked user key.
    ///
    /// Temporary API until the V2 user upgrade moves into the SDK encrypted migrator.
    pub fn get_user_key_version(&self) -> Result<UserKeyVersion, V2UpgradeReadinessError> {
        user_key_version(self.client.internal.get_key_store())
    }

    /// Returns the blockers to the V2 upgrade. An empty list means the account is safe to upgrade.
    ///
    /// Checks the personal ciphers and the key pair on the server, the data the user key rotation
    /// re-encrypts.
    ///
    /// Temporary API until the V2 user upgrade moves into the SDK encrypted migrator.
    pub async fn get_v2_upgrade_blockers(
        &self,
    ) -> Result<Vec<V2UpgradeBlocker>, V2UpgradeReadinessError> {
        let key_store = self.client.internal.get_key_store();
        let api_client = &self.client.internal.get_api_configurations().api_client;

        let mut blockers = cipher_blockers(key_store, api_client).await?;

        if self.is_key_pair_corrupt().await? {
            blockers.push(V2UpgradeBlocker::CorruptPrivateKey);
        }

        info!(?blockers, "Checked V2 upgrade readiness");
        Ok(blockers)
    }
}

fn user_key_version(
    key_store: &KeyStore<KeySlotIds>,
) -> Result<UserKeyVersion, V2UpgradeReadinessError> {
    let ctx = key_store.context();
    if !ctx.has_symmetric_key(SymmetricKeySlotId::User) {
        return Err(V2UpgradeReadinessError::UserKeyNotAvailable);
    }

    let is_v1 = ctx
        .is_v1_symmetric_key(SymmetricKeySlotId::User)
        .map_err(|_| V2UpgradeReadinessError::Crypto)?;
    if is_v1 {
        return Ok(UserKeyVersion::V1);
    }
    Ok(UserKeyVersion::V2)
}

/// Fetches the personal ciphers from `/sync` and reports the ones with legacy attachments and the
/// ones that fail to parse or decrypt.
async fn cipher_blockers(
    key_store: &KeyStore<KeySlotIds>,
    api_client: &ApiClient,
) -> Result<Vec<V2UpgradeBlocker>, V2UpgradeReadinessError> {
    let sync = api_client.sync_api().get(Some(true)).await.map_err(|e| {
        debug!(error = ?e);
        V2UpgradeReadinessError::Api
    })?;

    // Organization ciphers are encrypted with organization keys and are not rotated.
    let responses: Vec<CipherDetailsResponseModel> = sync
        .ciphers
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c.organization_id.is_none())
        .collect();

    let mut undecryptable = Vec::new();
    let mut ciphers = Vec::with_capacity(responses.len());
    for response in responses {
        let id = response.id.map(CipherId::new);
        match Cipher::try_from(response) {
            Ok(cipher) => ciphers.push(cipher),
            Err(_) => undecryptable.extend(id),
        }
    }

    let (_, failures) = key_store.decrypt_list_with_failures::<_, _, CipherView>(&ciphers);
    undecryptable.extend(failures.into_iter().filter_map(|c| c.id));

    // An attachment without its own key is encrypted with the cipher key or the user key.
    let legacy_attachments: Vec<CipherId> = ciphers
        .iter()
        .filter(|c| {
            c.attachments
                .iter()
                .flatten()
                .any(|attachment| attachment.key.is_none())
        })
        .filter_map(|c| c.id)
        .collect();

    let mut blockers = Vec::new();
    if !legacy_attachments.is_empty() {
        blockers.push(V2UpgradeBlocker::LegacyAttachments {
            cipher_ids: legacy_attachments,
        });
    }
    if !undecryptable.is_empty() {
        blockers.push(V2UpgradeBlocker::UndecryptableCiphers {
            cipher_ids: undecryptable,
        });
    }
    Ok(blockers)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitwarden_api_api::models::{
        AttachmentResponseModel, CipherType, KeysResponseModel, SyncResponseModel,
    };
    use bitwarden_core::{Client, client::ApiConfigurations};
    use bitwarden_crypto::{EncString, PrimitiveEncryptable, SymmetricKeyAlgorithm};
    use uuid::Uuid;

    use super::*;
    use crate::UserCryptoManagementClientExt;

    fn key_store_with_user_key(algorithm: SymmetricKeyAlgorithm) -> KeyStore<KeySlotIds> {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        {
            let mut ctx = store.context_mut();
            let key = ctx.make_symmetric_key(algorithm);
            ctx.persist_symmetric_key(key, SymmetricKeySlotId::User)
                .expect("the user key is persisted");
        }
        store
    }

    fn encrypt(key_store: &KeyStore<KeySlotIds>, value: &str) -> String {
        let mut ctx = key_store.context_mut();
        let encrypted: EncString = value
            .to_string()
            .encrypt(&mut ctx, SymmetricKeySlotId::User)
            .expect("encryption succeeds");
        encrypted.to_string()
    }

    /// A personal login cipher whose name is encrypted with the user key of `key_store`.
    fn cipher(key_store: &KeyStore<KeySlotIds>) -> CipherDetailsResponseModel {
        CipherDetailsResponseModel {
            id: Some(Uuid::new_v4()),
            name: Some(encrypt(key_store, "name")),
            r#type: Some(CipherType::Login),
            revision_date: Some("2024-01-01T00:00:00Z".to_string()),
            creation_date: Some("2024-01-01T00:00:00Z".to_string()),
            ..CipherDetailsResponseModel::default()
        }
    }

    /// An attachment with a file name encrypted with the user key of `key_store`, and an
    /// attachment key when `key` is set.
    fn attachment(
        key_store: &KeyStore<KeySlotIds>,
        key: Option<String>,
    ) -> AttachmentResponseModel {
        AttachmentResponseModel {
            id: Some(Uuid::new_v4().to_string()),
            file_name: Some(encrypt(key_store, "file.txt")),
            key,
            ..AttachmentResponseModel::default()
        }
    }

    fn wrapped_key(key_store: &KeyStore<KeySlotIds>) -> String {
        let mut ctx = key_store.context_mut();
        let key = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        ctx.wrap_symmetric_key(SymmetricKeySlotId::User, key)
            .expect("the attachment key is wrapped")
            .to_string()
    }

    fn sync_api(ciphers: Vec<CipherDetailsResponseModel>) -> ApiClient {
        ApiClient::new_mocked(move |mock| {
            mock.sync_api.expect_get().once().returning(move |_| {
                Ok(SyncResponseModel {
                    ciphers: Some(ciphers.clone()),
                    ..SyncResponseModel::default()
                })
            });
        })
    }

    fn cipher_id(cipher: &CipherDetailsResponseModel) -> CipherId {
        CipherId::new(cipher.id.expect("the cipher has an id"))
    }

    #[test]
    fn test_v1_user_key_version() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);

        assert_eq!(user_key_version(&key_store).unwrap(), UserKeyVersion::V1);
    }

    #[test]
    fn test_v2_user_key_version() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::XAes256Gcm);

        assert_eq!(user_key_version(&key_store).unwrap(), UserKeyVersion::V2);
    }

    #[test]
    fn test_user_key_version_without_user_key() {
        let key_store: KeyStore<KeySlotIds> = KeyStore::default();

        assert!(matches!(
            user_key_version(&key_store),
            Err(V2UpgradeReadinessError::UserKeyNotAvailable)
        ));
    }

    #[tokio::test]
    async fn test_clean_ciphers_have_no_blockers() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let mut keyed = cipher(&key_store);
        keyed.attachments = Some(vec![attachment(&key_store, Some(wrapped_key(&key_store)))]);
        let api_client = sync_api(vec![cipher(&key_store), keyed]);

        let blockers = cipher_blockers(&key_store, &api_client).await.unwrap();

        assert_eq!(blockers, vec![]);
    }

    #[tokio::test]
    async fn test_attachment_without_key_blocks() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let mut legacy = cipher(&key_store);
        legacy.attachments = Some(vec![
            attachment(&key_store, Some(wrapped_key(&key_store))),
            attachment(&key_store, None),
        ]);
        let legacy_id = cipher_id(&legacy);
        let api_client = sync_api(vec![cipher(&key_store), legacy]);

        let blockers = cipher_blockers(&key_store, &api_client).await.unwrap();

        assert_eq!(
            blockers,
            vec![V2UpgradeBlocker::LegacyAttachments {
                cipher_ids: vec![legacy_id]
            }]
        );
    }

    #[tokio::test]
    async fn test_cipher_key_wrapped_with_another_key_blocks() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let other_key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let mut corrupt = cipher(&key_store);
        corrupt.key = Some(wrapped_key(&other_key_store));
        let corrupt_id = cipher_id(&corrupt);
        let api_client = sync_api(vec![cipher(&key_store), corrupt]);

        let blockers = cipher_blockers(&key_store, &api_client).await.unwrap();

        assert_eq!(
            blockers,
            vec![V2UpgradeBlocker::UndecryptableCiphers {
                cipher_ids: vec![corrupt_id]
            }]
        );
    }

    #[tokio::test]
    async fn test_unparseable_cipher_blocks() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let mut unparseable = cipher(&key_store);
        unparseable.key = Some("not-an-enc-string".to_string());
        let unparseable_id = cipher_id(&unparseable);
        let api_client = sync_api(vec![unparseable]);

        let blockers = cipher_blockers(&key_store, &api_client).await.unwrap();

        assert_eq!(
            blockers,
            vec![V2UpgradeBlocker::UndecryptableCiphers {
                cipher_ids: vec![unparseable_id]
            }]
        );
    }

    #[tokio::test]
    async fn test_organization_ciphers_are_ignored() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let other_key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let mut organization_cipher = cipher(&other_key_store);
        organization_cipher.organization_id = Some(Uuid::new_v4());
        organization_cipher.attachments = Some(vec![attachment(&other_key_store, None)]);
        let api_client = sync_api(vec![organization_cipher]);

        let blockers = cipher_blockers(&key_store, &api_client).await.unwrap();

        assert_eq!(blockers, vec![]);
    }

    #[tokio::test]
    async fn test_sync_failure_is_an_api_error() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let api_client = ApiClient::new_mocked(|mock| {
            mock.sync_api.expect_get().once().returning(|_| {
                Err(bitwarden_api_api::apis::Error::Serde(
                    serde_json::Error::io(std::io::Error::other("API error")),
                ))
            });
        });

        let result = cipher_blockers(&key_store, &api_client).await;

        assert!(matches!(result, Err(V2UpgradeReadinessError::Api)));
    }

    /// Builds a client holding a user key of `algorithm`, with its API calls served by
    /// `api_client`.
    fn client(algorithm: SymmetricKeyAlgorithm, api_client: ApiClient) -> Client {
        let client = Client::builder()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(api_client)))
            .build();
        {
            let key_store = client.internal.get_key_store();
            let mut ctx = key_store.context_mut();
            let key = ctx.make_symmetric_key(algorithm);
            ctx.persist_symmetric_key(key, SymmetricKeySlotId::User)
                .expect("the user key is persisted");
        }
        client
    }

    #[tokio::test]
    async fn test_undecryptable_private_key_blocks() {
        let api_client = ApiClient::new_mocked(|mock| {
            mock.sync_api
                .expect_get()
                .once()
                .returning(|_| Ok(SyncResponseModel::default()));
            mock.accounts_api.expect_get_keys().once().returning(|| {
                Ok(KeysResponseModel {
                    object: None,
                    key: None,
                    public_key: Some("public-key".to_string()),
                    private_key: Some("not-an-enc-string".to_string()),
                    account_keys: None,
                })
            });
        });
        let client = client(SymmetricKeyAlgorithm::Aes256CbcHmac, api_client);

        let blockers = client
            .user_crypto_management()
            .get_v2_upgrade_blockers()
            .await
            .unwrap();

        assert_eq!(blockers, vec![V2UpgradeBlocker::CorruptPrivateKey]);
    }

    #[tokio::test]
    async fn test_v2_user_key_skips_the_key_pair_check() {
        let api_client = ApiClient::new_mocked(|mock| {
            mock.sync_api
                .expect_get()
                .once()
                .returning(|_| Ok(SyncResponseModel::default()));
            mock.accounts_api.expect_get_keys().never();
        });
        let client = client(SymmetricKeyAlgorithm::XAes256Gcm, api_client);

        let blockers = client
            .user_crypto_management()
            .get_v2_upgrade_blockers()
            .await
            .unwrap();

        assert_eq!(blockers, vec![]);
    }
}
