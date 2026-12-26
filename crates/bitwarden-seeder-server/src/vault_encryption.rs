use bitwarden_api_api::models::FolderRequestModel;
use bitwarden_collections::{
    collection::{Collection, CollectionView},
    collection_client::CollectionsClient,
    error::CollectionEncryptError,
};
use bitwarden_core::{FromClient, key_management::KeySlotIds};
use bitwarden_crypto::{CryptoError, KeyStore};
use bitwarden_vault::FolderAddEditRequest;
use thiserror::Error;

use crate::SeederClient;

/// Encrypts vault data with the loaded keys.
#[derive(uniffi::Object)]
pub struct VaultEncryptionClient {
    key_store: KeyStore<KeySlotIds>,
    collections: CollectionsClient,
}

/// Errors that can occur when encrypting vault data.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum VaultEncryptionError {
    /// The client has no user key.
    #[error("The user keys must be loaded first")]
    MissingUserKey,
    /// The client has no key for the organization.
    #[error("The organization keys must be loaded first")]
    MissingOrganizationKey,
    /// The SDK could not encrypt the data with the loaded key.
    #[error("The data could not be encrypted")]
    EncryptionFailed,
}

#[uniffi::export]
impl SeederClient {
    /// Vault encryption operations.
    pub fn vault_encryption(&self) -> VaultEncryptionClient {
        VaultEncryptionClient {
            key_store: self.0.internal.get_key_store().clone(),
            collections: CollectionsClient::from_client(&self.0),
        }
    }
}

#[uniffi::export]
impl VaultEncryptionClient {
    /// Encrypts a request to add or edit a folder with the user key.
    pub fn encrypt_folder(
        &self,
        request: FolderAddEditRequest,
    ) -> Result<FolderRequestModel, VaultEncryptionError> {
        self.key_store
            .encrypt(request)
            .map_err(|error| match error {
                CryptoError::MissingKeyId(_) => VaultEncryptionError::MissingUserKey,
                _ => VaultEncryptionError::EncryptionFailed,
            })
    }

    /// Encrypts a collection with the key of its organization.
    pub fn encrypt_collection(
        &self,
        collection: CollectionView,
    ) -> Result<Collection, VaultEncryptionError> {
        self.collections
            .encrypt(collection)
            .map_err(|error| match error {
                CollectionEncryptError::Crypto(CryptoError::MissingKeyId(_)) => {
                    VaultEncryptionError::MissingOrganizationKey
                }
                _ => VaultEncryptionError::EncryptionFailed,
            })
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_collections::collection::CollectionType;
    use bitwarden_core::key_management::SymmetricKeySlotId;
    use bitwarden_crypto::{Decryptable, EncString};

    use super::*;
    use crate::key_creation::tests::{client_with_new_account, load_new_organization};

    #[tokio::test]
    async fn encrypted_folder_and_collection_decrypt_with_the_loaded_keys() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let vault_encryption = client.vault_encryption();

        let folder = vault_encryption
            .encrypt_folder(FolderAddEditRequest {
                name: "Folder".to_string(),
            })
            .unwrap();
        let collection = vault_encryption
            .encrypt_collection(CollectionView {
                id: None,
                organization_id,
                name: "Collection".to_string(),
                external_id: None,
                hide_passwords: false,
                read_only: false,
                manage: false,
                r#type: CollectionType::SharedCollection,
                has_enabled_access_rule: None,
            })
            .unwrap();

        let key_store = client.0.internal.get_key_store();
        let folder_name: String = folder
            .name
            .parse::<EncString>()
            .unwrap()
            .decrypt(&mut key_store.context(), SymmetricKeySlotId::User)
            .unwrap();
        let collection: CollectionView = key_store.decrypt(&collection).unwrap();
        assert_eq!(folder_name, "Folder");
        assert_eq!(collection.name, "Collection");
    }
}
