use std::sync::Arc;

use bitwarden_api_api::models::{
    CipherRequestModel, CollectionDetailsResponseModel, FolderRequestModel, FolderResponseModel,
};
use bitwarden_collections::{
    collection::{Collection, CollectionView},
    collection_client::CollectionsClient,
    error::CollectionEncryptError,
};
use bitwarden_core::{FromClient, client::internal::InternalClient};
use bitwarden_crypto::CryptoError;
use bitwarden_vault::{
    CipherView, EncryptMode, Folder, FolderAddEditRequest, FolderView, encrypt_cipher_request,
    should_use_blob_encryption,
};
use thiserror::Error;

use crate::SeederClient;

/// Encrypts and decrypts vault data with the loaded keys.
///
/// The decryption takes the response that the server sends to a client.
#[derive(uniffi::Object)]
pub struct VaultCryptoClient {
    internal: Arc<InternalClient>,
    collections: CollectionsClient,
}

/// Errors that can occur when encrypting or decrypting vault data.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum VaultCryptoError {
    /// The client has no user id. Loading the keys sets it.
    #[error("The user id is not set, the keys must be loaded first")]
    MissingUserId,
    /// The client has no user key.
    #[error("The user keys must be loaded first")]
    MissingUserKey,
    /// The client has no key for the organization.
    #[error("The organization keys must be loaded first")]
    MissingOrganizationKey,
    /// The format of the cipher always has a cipher key.
    #[error("The cipher must be encrypted with a cipher key")]
    CipherKeyRequired,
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
            internal: self.0.internal.clone(),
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
        self.internal
            .get_key_store()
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
        self.internal
            .get_key_store()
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

    /// Encrypts a cipher, by default with its own cipher key.
    ///
    /// The user key protects a personal cipher, and the organization key protects an organization
    /// cipher. That key wraps the cipher key, or encrypts the fields directly if `use_cipher_key`
    /// is false.
    #[uniffi::method(default(use_cipher_key = true))]
    pub fn encrypt_cipher(
        &self,
        cipher: CipherView,
        use_cipher_key: bool,
    ) -> Result<CipherRequestModel, VaultCryptoError> {
        let user_id = self
            .internal
            .get_user_id()
            .ok_or(VaultCryptoError::MissingUserId)?;
        let key_store = self.internal.get_key_store();
        let organization_id = cipher.organization_id;

        let use_blob = should_use_blob_encryption(&key_store.context(), organization_id);
        let mode = match (use_blob, use_cipher_key) {
            (true, true) => EncryptMode::Blob(cipher),
            (true, false) => return Err(VaultCryptoError::CipherKeyRequired),
            (false, true) => EncryptMode::Legacy(cipher),
            (false, false) => EncryptMode::LegacyWithoutCipherKey(cipher),
        };

        encrypt_cipher_request(key_store, user_id, mode).map_err(|error| match error {
            CryptoError::MissingKeyId(_) if organization_id.is_some() => {
                VaultCryptoError::MissingOrganizationKey
            }
            CryptoError::MissingKeyId(_) => VaultCryptoError::MissingUserKey,
            _ => VaultCryptoError::EncryptionFailed,
        })
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_collections::collection::CollectionType;
    use bitwarden_core::key_management::SymmetricKeySlotId;
    use bitwarden_crypto::{Decryptable, EncString};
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

    #[tokio::test]
    async fn encrypted_cipher_decrypts_with_the_loaded_keys() {
        let client = client_with_new_account().await;
        let cipher: CipherView = serde_json::from_value(serde_json::json!({
            "collectionIds": [],
            "name": "Login",
            "type": 1,
            "login": { "username": "user", "password": "password" },
            "favorite": false,
            "reprompt": 0,
            "organizationUseTotp": false,
            "edit": true,
            "viewPassword": true,
            "creationDate": "2026-01-01T00:00:00Z",
            "revisionDate": "2026-01-01T00:00:00Z",
        }))
        .unwrap();

        let request = client
            .vault_crypto()
            .encrypt_cipher(cipher.clone(), true)
            .unwrap();
        let request_without_cipher_key =
            client.vault_crypto().encrypt_cipher(cipher, false).unwrap();

        let mut ctx = client.0.internal.get_key_store().context();
        let cipher_key: EncString = request.key.unwrap().parse().unwrap();
        let cipher_key = ctx
            .unwrap_symmetric_key(SymmetricKeySlotId::User, &cipher_key)
            .unwrap();
        let name: EncString = request.name.unwrap().parse().unwrap();
        let name: String = name.decrypt(&mut ctx, cipher_key).unwrap();
        assert_eq!(name, "Login");

        assert_eq!(request_without_cipher_key.key, None);
        let name: EncString = request_without_cipher_key.name.unwrap().parse().unwrap();
        let name: String = name.decrypt(&mut ctx, SymmetricKeySlotId::User).unwrap();
        assert_eq!(name, "Login");
    }
}
