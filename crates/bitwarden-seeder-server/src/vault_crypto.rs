use bitwarden_api_api::models::{
    CollectionDetailsResponseModel, FolderRequestModel, FolderResponseModel,
};
use bitwarden_collections::{
    collection::{Collection, CollectionView},
    collection_client::CollectionsClient,
    error::CollectionEncryptError,
};
use bitwarden_core::{FromClient, key_management::KeySlotIds};
use bitwarden_crypto::{CryptoError, KeyStore};
use bitwarden_vault::{Folder, FolderAddEditRequest, FolderView};
use thiserror::Error;

use crate::SeederClient;

/// Encrypts and decrypts vault data with the loaded keys.
///
/// The decryption takes the response that the server sends to a client.
#[derive(uniffi::Object)]
pub struct VaultCryptoClient {
    key_store: KeyStore<KeySlotIds>,
    collections: CollectionsClient,
}

/// Errors that can occur when encrypting or decrypting vault data.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum VaultCryptoError {
    /// The client has no user key.
    #[error("The user keys must be loaded first")]
    MissingUserKey,
    /// The client has no key for the organization.
    #[error("The organization keys must be loaded first")]
    MissingOrganizationKey,
    /// The SDK could not encrypt the data with the loaded key.
    #[error("The data could not be encrypted")]
    EncryptionFailed,
    /// The server response has missing or malformed fields.
    #[error("The server response could not be parsed")]
    InvalidResponse,
    /// The loaded keys do not decrypt the data.
    #[error("The data could not be decrypted with the loaded keys")]
    DecryptionFailed,
}

#[uniffi::export]
impl SeederClient {
    /// Vault encryption and decryption operations.
    pub fn vault_crypto(&self) -> VaultCryptoClient {
        VaultCryptoClient {
            key_store: self.0.internal.get_key_store().clone(),
            collections: CollectionsClient::from_client(&self.0),
        }
    }
}

#[uniffi::export]
impl VaultCryptoClient {
    /// Encrypts a request to add or edit a folder with the user key.
    pub fn encrypt_folder(
        &self,
        request: FolderAddEditRequest,
    ) -> Result<FolderRequestModel, VaultCryptoError> {
        self.key_store
            .encrypt(request)
            .map_err(|error| match error {
                CryptoError::MissingKeyId(_) => VaultCryptoError::MissingUserKey,
                _ => VaultCryptoError::EncryptionFailed,
            })
    }

    /// Decrypts a folder.
    pub fn decrypt_folder(
        &self,
        response: FolderResponseModel,
    ) -> Result<FolderView, VaultCryptoError> {
        let folder = Folder::try_from(response).map_err(|_| VaultCryptoError::InvalidResponse)?;
        self.key_store
            .decrypt(&folder)
            .map_err(|_| VaultCryptoError::DecryptionFailed)
    }

    /// Encrypts a collection with the key of its organization.
    pub fn encrypt_collection(
        &self,
        collection: CollectionView,
    ) -> Result<Collection, VaultCryptoError> {
        self.collections
            .encrypt(collection)
            .map_err(|error| match error {
                CollectionEncryptError::Crypto(CryptoError::MissingKeyId(_)) => {
                    VaultCryptoError::MissingOrganizationKey
                }
                _ => VaultCryptoError::EncryptionFailed,
            })
    }

    /// Decrypts a collection.
    pub fn decrypt_collection(
        &self,
        response: CollectionDetailsResponseModel,
    ) -> Result<CollectionView, VaultCryptoError> {
        let collection =
            Collection::try_from(response).map_err(|_| VaultCryptoError::InvalidResponse)?;
        self.collections
            .decrypt(collection)
            .map_err(|_| VaultCryptoError::DecryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_collections::collection::CollectionType;
    use serde_json::json;

    use super::*;
    use crate::key_creation::tests::{client_with_new_account, load_new_organization};

    #[tokio::test]
    async fn encrypted_folder_and_collection_decrypt() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let vault_crypto = client.vault_crypto();

        let folder = vault_crypto
            .encrypt_folder(FolderAddEditRequest {
                name: "Folder".to_string(),
            })
            .unwrap();
        let collection = vault_crypto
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

        let folder = vault_crypto
            .decrypt_folder(FolderResponseModel {
                name: Some(folder.name),
                revision_date: Some("2026-01-01T00:00:00Z".to_string()),
                ..Default::default()
            })
            .unwrap();
        let collection = vault_crypto
            .decrypt_collection(
                serde_json::from_value(json!({
                    "organizationId": organization_id,
                    "name": collection.name,
                    "readOnly": false,
                    "hidePasswords": false,
                    "manage": false,
                    "type": 0,
                }))
                .unwrap(),
            )
            .unwrap();

        assert_eq!(folder.name, "Folder");
        assert_eq!(collection.name, "Collection");
    }
}
