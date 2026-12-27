use bitwarden_api_api::models::{
    CollectionDetailsResponseModel, FolderRequestModel, FolderResponseModel,
};
use bitwarden_collections::{
    collection::{Collection, CollectionView},
    collection_client::CollectionsClient,
    error::CollectionEncryptError,
};
use bitwarden_core::{
    FromClient,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::{CryptoError, Decryptable, KeyStore};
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
        let Folder {
            id,
            name,
            revision_date,
        } = Folder::try_from(response).map_err(|_| VaultCryptoError::InvalidResponse)?;

        // The SDK folder decryption returns an empty name if the name does not decrypt.
        let name = name
            .decrypt(&mut self.key_store.context(), SymmetricKeySlotId::User)
            .map_err(|_| VaultCryptoError::DecryptionFailed)?;

        Ok(FolderView {
            id,
            name,
            revision_date,
        })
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
    use bitwarden_core::OrganizationId;
    use serde_json::json;

    use super::*;
    use crate::key_creation::tests::{client_with_new_account, load_new_organization};

    /// Encrypts a folder and returns the response that the server sends for it.
    fn seed_folder(client: &SeederClient) -> FolderResponseModel {
        let folder = client
            .vault_crypto()
            .encrypt_folder(FolderAddEditRequest {
                name: "Folder".to_string(),
            })
            .unwrap();

        FolderResponseModel {
            name: Some(folder.name),
            revision_date: Some("2026-01-01T00:00:00Z".to_string()),
            ..Default::default()
        }
    }

    /// Encrypts a collection and returns the response that the server sends for it.
    fn seed_collection(
        client: &SeederClient,
        organization_id: OrganizationId,
    ) -> CollectionDetailsResponseModel {
        let collection = client
            .vault_crypto()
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

        serde_json::from_value(json!({
            "organizationId": organization_id,
            "name": collection.name,
            "readOnly": false,
            "hidePasswords": false,
            "manage": false,
            "type": 0,
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn encrypted_folder_and_collection_decrypt() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let vault_crypto = client.vault_crypto();

        let folder = vault_crypto.decrypt_folder(seed_folder(&client)).unwrap();
        let collection = vault_crypto
            .decrypt_collection(seed_collection(&client, organization_id))
            .unwrap();

        assert_eq!(folder.name, "Folder");
        assert_eq!(collection.name, "Collection");
    }

    #[tokio::test]
    async fn folder_of_another_account_does_not_decrypt() {
        let folder = seed_folder(&client_with_new_account().await);

        let result = client_with_new_account()
            .await
            .vault_crypto()
            .decrypt_folder(folder);

        assert!(matches!(result, Err(VaultCryptoError::DecryptionFailed)));
    }

    #[tokio::test]
    async fn collection_of_another_organization_does_not_decrypt() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let other_organization_id = load_new_organization(&client).await;
        let mut collection = seed_collection(&client, organization_id);
        collection.organization_id = Some(other_organization_id.into());

        let result = client.vault_crypto().decrypt_collection(collection);

        assert!(matches!(result, Err(VaultCryptoError::DecryptionFailed)));
    }
}
