//! Readiness checks for the V2 user key upgrade.
//!
//! Temporary API until the V2 user upgrade moves into the SDK encrypted migrator. Exposed to
//! UniFFI only.

use bitwarden_core::key_management::{KeySlotIds, SymmetricKeySlotId};
use bitwarden_crypto::KeyStore;
use bitwarden_error::bitwarden_error;
use bitwarden_state::repository::Repository;
use bitwarden_vault::{
    AttachmentEncryptionVersion, Cipher, CipherId, CipherOwner, CipherView, StrictDecrypt,
};
use thiserror::Error;
use tracing::debug;

use crate::{
    UserCryptoManagementClient,
    public_key_encryption_key_pair_regeneration::{self, KeyPairRegenerationError},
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

/// Errors returned by the V2 upgrade readiness checks.
///
/// Temporary API until the V2 user upgrade moves into the SDK encrypted migrator.
#[derive(Debug, Error)]
#[bitwarden_error(flat)]
pub enum V2UpgradeReadinessError {
    /// The user key is not in the key store, so the client is locked or not initialized.
    #[error("User key is not available in key store")]
    UserKeyNotAvailable,
    /// The cipher repository cannot be read.
    #[error("Cipher state is not available")]
    CipherStateUnavailable,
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
        get_user_key_version(self.client.internal.get_key_store())
    }

    /// Returns the personal ciphers in local state with a
    /// [`AttachmentEncryptionVersion::LegacyNoKeyV1`] attachment.
    ///
    /// Temporary API until the V2 user upgrade moves into the SDK encrypted migrator.
    pub async fn get_ciphers_with_legacy_attachments(
        &self,
    ) -> Result<Vec<CipherId>, V2UpgradeReadinessError> {
        let repository = self
            .client
            .platform()
            .state()
            .get::<Cipher>()
            .map_err(|e| {
                debug!(error = ?e);
                V2UpgradeReadinessError::CipherStateUnavailable
            })?;
        get_ciphers_with_legacy_attachments(repository.as_ref()).await
    }

    /// Returns the personal ciphers in local state with a cipher key or field that fails to decrypt
    /// with the user key.
    ///
    /// Temporary API until the V2 user upgrade moves into the SDK encrypted migrator.
    pub async fn get_undecryptable_ciphers(
        &self,
    ) -> Result<Vec<CipherId>, V2UpgradeReadinessError> {
        let repository = self
            .client
            .platform()
            .state()
            .get::<Cipher>()
            .map_err(|e| {
                debug!(error = ?e);
                V2UpgradeReadinessError::CipherStateUnavailable
            })?;
        get_undecryptable_ciphers(self.client.internal.get_key_store(), repository.as_ref()).await
    }

    /// Returns whether the private key on the server is missing, fails to decrypt, or does not
    /// match the public key. Returns `false` for a V2 user key.
    ///
    /// Temporary API until the V2 user upgrade moves into the SDK encrypted migrator.
    pub async fn is_private_key_corrupt(&self) -> Result<bool, V2UpgradeReadinessError> {
        let key_store = self.client.internal.get_key_store();
        require_user_key(key_store)?;

        let api_client = &self.client.internal.get_api_configurations().api_client;
        Ok(
            public_key_encryption_key_pair_regeneration::is_private_key_corrupt(
                key_store, api_client,
            )
            .await?,
        )
    }
}

fn get_user_key_version(
    key_store: &KeyStore<KeySlotIds>,
) -> Result<UserKeyVersion, V2UpgradeReadinessError> {
    require_user_key(key_store)?;

    let is_v1 = key_store
        .context()
        .is_v1_symmetric_key(SymmetricKeySlotId::User)
        .map_err(|_| V2UpgradeReadinessError::Crypto)?;
    if is_v1 {
        return Ok(UserKeyVersion::V1);
    }
    Ok(UserKeyVersion::V2)
}

async fn get_ciphers_with_legacy_attachments(
    repository: &dyn Repository<Cipher>,
) -> Result<Vec<CipherId>, V2UpgradeReadinessError> {
    let ciphers = personal_ciphers(repository).await?;

    Ok(ciphers
        .iter()
        .filter(|c| {
            c.attachments.iter().flatten().any(|attachment| {
                attachment.encryption_version() == AttachmentEncryptionVersion::LegacyNoKeyV1
            })
        })
        .filter_map(|c| c.id)
        .collect())
}

async fn get_undecryptable_ciphers(
    key_store: &KeyStore<KeySlotIds>,
    repository: &dyn Repository<Cipher>,
) -> Result<Vec<CipherId>, V2UpgradeReadinessError> {
    require_user_key(key_store)?;
    let ciphers: Vec<StrictDecrypt<Cipher>> = personal_ciphers(repository)
        .await?
        .into_iter()
        .map(StrictDecrypt)
        .collect();

    // Strict decryption fails a cipher when any field fails to decrypt.
    let (_, failures) = key_store.decrypt_list_with_failures::<_, _, CipherView>(&ciphers);
    Ok(failures.into_iter().filter_map(|c| c.0.id).collect())
}

fn require_user_key(key_store: &KeyStore<KeySlotIds>) -> Result<(), V2UpgradeReadinessError> {
    if !key_store
        .context()
        .has_symmetric_key(SymmetricKeySlotId::User)
    {
        return Err(V2UpgradeReadinessError::UserKeyNotAvailable);
    }
    Ok(())
}

/// Reads the ciphers from local state. Organization ciphers are encrypted with organization keys
/// and are not rotated.
async fn personal_ciphers(
    repository: &dyn Repository<Cipher>,
) -> Result<Vec<Cipher>, V2UpgradeReadinessError> {
    let ciphers = repository.list().await.map_err(|e| {
        debug!(error = ?e);
        V2UpgradeReadinessError::CipherStateUnavailable
    })?;

    Ok(ciphers
        .into_iter()
        .filter(|c| c.owner() == CipherOwner::User)
        .collect())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitwarden_api_api::{
        apis::ApiClient,
        models::{
            AttachmentResponseModel, CipherDetailsResponseModel, CipherType, KeysResponseModel,
        },
    };
    use bitwarden_core::{Client, client::ApiConfigurations};
    use bitwarden_crypto::{EncString, PrimitiveEncryptable, SymmetricKeyAlgorithm};
    use bitwarden_test::MemoryRepository;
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

    /// A fresh symmetric key wrapped with the user key of `key_store`.
    fn wrapped_key(key_store: &KeyStore<KeySlotIds>) -> String {
        let mut ctx = key_store.context_mut();
        let key = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        ctx.wrap_symmetric_key(SymmetricKeySlotId::User, key)
            .expect("the key is wrapped")
            .to_string()
    }

    /// A personal login cipher whose name is encrypted with the user key of `key_store`.
    fn cipher_response(key_store: &KeyStore<KeySlotIds>) -> CipherDetailsResponseModel {
        CipherDetailsResponseModel {
            id: Some(Uuid::new_v4()),
            name: Some(encrypt(key_store, "name")),
            r#type: Some(CipherType::Login),
            revision_date: Some("2024-01-01T00:00:00Z".to_string()),
            creation_date: Some("2024-01-01T00:00:00Z".to_string()),
            ..CipherDetailsResponseModel::default()
        }
    }

    fn cipher(key_store: &KeyStore<KeySlotIds>) -> Cipher {
        Cipher::try_from(cipher_response(key_store)).expect("the cipher parses")
    }

    /// A cipher with one attachment of the given version.
    fn cipher_with_attachment(
        key_store: &KeyStore<KeySlotIds>,
        version: AttachmentEncryptionVersion,
    ) -> Cipher {
        let key = match version {
            AttachmentEncryptionVersion::LegacyNoKeyV1 => None,
            AttachmentEncryptionVersion::AttachmentKeyV2 => Some(wrapped_key(key_store)),
        };
        let response = CipherDetailsResponseModel {
            attachments: Some(vec![AttachmentResponseModel {
                id: Some(Uuid::new_v4().to_string()),
                file_name: Some(encrypt(key_store, "file.txt")),
                key,
                ..AttachmentResponseModel::default()
            }]),
            ..cipher_response(key_store)
        };
        Cipher::try_from(response).expect("the cipher parses")
    }

    fn organization_owned(cipher: Cipher) -> Cipher {
        Cipher {
            organization_id: Some(bitwarden_core::OrganizationId::new_v4()),
            ..cipher
        }
    }

    async fn repository(ciphers: &[Cipher]) -> Arc<MemoryRepository<Cipher>> {
        let repository = Arc::new(MemoryRepository::<Cipher>::default());
        for cipher in ciphers {
            repository
                .set(cipher.id.expect("the cipher has an id"), cipher.clone())
                .await
                .expect("the repository is in memory");
        }
        repository
    }

    fn id(cipher: &Cipher) -> CipherId {
        cipher.id.expect("the cipher has an id")
    }

    #[test]
    fn test_v1_user_key_version() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);

        assert_eq!(
            get_user_key_version(&key_store).unwrap(),
            UserKeyVersion::V1
        );
    }

    #[test]
    fn test_v2_user_key_version() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::XAes256Gcm);

        assert_eq!(
            get_user_key_version(&key_store).unwrap(),
            UserKeyVersion::V2
        );
    }

    #[test]
    fn test_user_key_version_without_user_key() {
        let key_store: KeyStore<KeySlotIds> = KeyStore::default();

        assert!(matches!(
            get_user_key_version(&key_store),
            Err(V2UpgradeReadinessError::UserKeyNotAvailable)
        ));
    }

    #[tokio::test]
    async fn test_ciphers_with_legacy_attachments() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let legacy = cipher_with_attachment(&key_store, AttachmentEncryptionVersion::LegacyNoKeyV1);
        let repository = repository(&[
            cipher(&key_store),
            cipher_with_attachment(&key_store, AttachmentEncryptionVersion::AttachmentKeyV2),
            legacy.clone(),
            organization_owned(cipher_with_attachment(
                &key_store,
                AttachmentEncryptionVersion::LegacyNoKeyV1,
            )),
        ])
        .await;

        let ids = get_ciphers_with_legacy_attachments(repository.as_ref())
            .await
            .unwrap();

        assert_eq!(ids, vec![id(&legacy)]);
    }

    #[tokio::test]
    async fn test_undecryptable_ciphers() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let other_key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let corrupt = Cipher {
            key: Some(wrapped_key(&other_key_store).parse().unwrap()),
            ..cipher(&key_store)
        };
        let repository = repository(&[
            cipher(&key_store),
            corrupt.clone(),
            organization_owned(cipher(&other_key_store)),
        ])
        .await;

        let ids = get_undecryptable_ciphers(&key_store, repository.as_ref())
            .await
            .unwrap();

        assert_eq!(ids, vec![id(&corrupt)]);
    }

    #[tokio::test]
    async fn test_clean_ciphers_report_nothing() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let repository = repository(&[
            cipher(&key_store),
            cipher_with_attachment(&key_store, AttachmentEncryptionVersion::AttachmentKeyV2),
        ])
        .await;

        assert_eq!(
            get_ciphers_with_legacy_attachments(repository.as_ref())
                .await
                .unwrap(),
            vec![]
        );
        assert_eq!(
            get_undecryptable_ciphers(&key_store, repository.as_ref())
                .await
                .unwrap(),
            vec![]
        );
    }

    #[tokio::test]
    async fn test_corrupt_field_reported() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let other_key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let corrupt = Cipher {
            notes: Some(encrypt(&other_key_store, "notes").parse().unwrap()),
            ..cipher(&key_store)
        };
        let repository = repository(&[cipher(&key_store), corrupt.clone()]).await;

        let ids = get_undecryptable_ciphers(&key_store, repository.as_ref())
            .await
            .unwrap();

        assert_eq!(ids, vec![id(&corrupt)]);
    }

    #[tokio::test]
    async fn test_locked_cipher_check() {
        let key_store = key_store_with_user_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let repository = repository(&[cipher(&key_store)]).await;
        let locked: KeyStore<KeySlotIds> = KeyStore::default();

        let result = get_undecryptable_ciphers(&locked, repository.as_ref()).await;

        assert!(matches!(
            result,
            Err(V2UpgradeReadinessError::UserKeyNotAvailable)
        ));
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
    async fn test_client_reads_the_registered_cipher_repository() {
        let client = client(
            SymmetricKeyAlgorithm::Aes256CbcHmac,
            ApiClient::new_mocked(|_| {}),
        );
        let legacy = cipher_with_attachment(
            client.internal.get_key_store(),
            AttachmentEncryptionVersion::LegacyNoKeyV1,
        );
        client
            .platform()
            .state()
            .register_client_managed(repository(std::slice::from_ref(&legacy)).await);

        let ids = client
            .user_crypto_management()
            .get_ciphers_with_legacy_attachments()
            .await
            .unwrap();

        assert_eq!(ids, vec![id(&legacy)]);
    }

    #[tokio::test]
    async fn test_undecryptable_private_key_is_corrupt() {
        let api_client = ApiClient::new_mocked(|mock| {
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

        assert!(
            client
                .user_crypto_management()
                .is_private_key_corrupt()
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_locked_key_pair_check() {
        let api_client = ApiClient::new_mocked(|mock| {
            mock.accounts_api.expect_get_keys().never();
        });
        let client = Client::builder()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(api_client)))
            .build();

        let result = client
            .user_crypto_management()
            .is_private_key_corrupt()
            .await;

        assert!(matches!(
            result,
            Err(V2UpgradeReadinessError::UserKeyNotAvailable)
        ));
    }

    #[tokio::test]
    async fn test_v2_user_key_skips_the_private_key_check() {
        let api_client = ApiClient::new_mocked(|mock| {
            mock.accounts_api.expect_get_keys().never();
        });
        let client = client(SymmetricKeyAlgorithm::XAes256Gcm, api_client);

        assert!(
            !client
                .user_crypto_management()
                .is_private_key_corrupt()
                .await
                .unwrap()
        );
    }
}
