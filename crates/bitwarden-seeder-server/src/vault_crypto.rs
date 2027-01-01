use std::sync::Arc;

use bitwarden_api_api::models::{
    CipherDetailsResponseModel, CipherRequestModel, CollectionDetailsResponseModel,
    FolderRequestModel, FolderResponseModel,
};
use bitwarden_collections::{
    collection::{Collection, CollectionView},
    collection_client::CollectionsClient,
    error::CollectionEncryptError,
};
use bitwarden_core::{
    FromClient, client::internal::InternalClient, key_management::SymmetricKeySlotId,
};
use bitwarden_crypto::{CryptoError, Decryptable};
use bitwarden_vault::{
    Cipher, CipherView, EncryptMode, Folder, FolderAddEditRequest, FolderView, decrypt_cipher,
    encrypt_cipher_request, should_use_blob_encryption,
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
        let Folder {
            id,
            name,
            revision_date,
        } = Folder::try_from(response).map_err(|_| VaultCryptoError::InvalidResponse)?;

        // The SDK folder decryption returns an empty name if the name does not decrypt.
        let name = name
            .decrypt(
                &mut self.internal.get_key_store().context(),
                SymmetricKeySlotId::User,
            )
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

    /// Decrypts a cipher and the file names of its attachments.
    pub fn decrypt_cipher(
        &self,
        response: CipherDetailsResponseModel,
    ) -> Result<CipherView, VaultCryptoError> {
        let cipher = Cipher::try_from(response).map_err(|_| VaultCryptoError::InvalidResponse)?;
        decrypt_cipher(self.internal.get_key_store(), cipher, true)
            .map_err(|_| VaultCryptoError::DecryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_collections::collection::CollectionType;
    use bitwarden_core::OrganizationId;
    use bitwarden_crypto::{PrivateKey, PublicKeyEncryptionAlgorithm};
    use serde_json::{Value, json};

    use super::*;
    use crate::key_creation::tests::{
        client_with_new_account, load_new_organization, load_new_organization_of,
    };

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

    /// Encrypts a cipher and returns the response that the server sends for it.
    fn seed_cipher(client: &SeederClient, use_cipher_key: bool) -> CipherDetailsResponseModel {
        seed_cipher_with(client, json!({}), use_cipher_key)
    }

    /// Like [`seed_cipher`], with `extra` set on top of the cipher.
    fn seed_cipher_with(
        client: &SeederClient,
        extra: Value,
        use_cipher_key: bool,
    ) -> CipherDetailsResponseModel {
        let mut cipher = json!({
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
        });
        cipher
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let request = client
            .vault_crypto()
            .encrypt_cipher(serde_json::from_value(cipher).unwrap(), use_cipher_key)
            .unwrap();

        let mut response = serde_json::to_value(request).unwrap();
        response["creationDate"] = json!("2026-01-01T00:00:00Z");
        response["revisionDate"] = json!("2026-01-01T00:00:00Z");
        serde_json::from_value(response).unwrap()
    }

    #[tokio::test]
    async fn encrypted_cipher_decrypts() {
        let client = client_with_new_account().await;

        for use_cipher_key in [true, false] {
            let response = seed_cipher(&client, use_cipher_key);
            assert_eq!(response.key.is_some(), use_cipher_key);

            let cipher = client.vault_crypto().decrypt_cipher(response).unwrap();
            assert_eq!(cipher.name, "Login");
            assert_eq!(cipher.login.unwrap().password.as_deref(), Some("password"));
        }
    }

    #[tokio::test]
    async fn encrypted_passkey_decrypts() {
        let client = client_with_new_account().await;
        let passkey = json!({
            "credentialId": "b8a2a1b5-3d5c-4d3c-9d55-0f6b8f6a3c11",
            "keyType": "public-key",
            "keyAlgorithm": "ECDSA",
            "keyCurve": "P-256",
            "keyValue": "private key",
            "rpId": "example.com",
            "counter": "0",
            "discoverable": "true",
            "creationDate": "2026-01-01T00:00:00Z",
        });

        let response = seed_cipher_with(
            &client,
            json!({ "login": { "fido2Credentials": [passkey] } }),
            true,
        );
        let cipher = client.vault_crypto().decrypt_cipher(response).unwrap();

        let decrypted = cipher.login.unwrap().fido2_credentials.unwrap();
        assert_eq!(serde_json::to_value(decrypted).unwrap(), json!([passkey]));
    }

    #[tokio::test]
    async fn client_with_only_organization_keys_encrypts_a_cipher() {
        let owner_public_key =
            PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1).to_public_key();
        let client = SeederClient::new();
        let organization_id = load_new_organization_of(&client, owner_public_key).await;

        let response =
            seed_cipher_with(&client, json!({ "organizationId": organization_id }), true);
        let cipher = client.vault_crypto().decrypt_cipher(response).unwrap();

        assert_eq!(cipher.organization_id, Some(organization_id));
        assert_eq!(cipher.name, "Login");
    }

    #[tokio::test]
    async fn cipher_of_another_account_does_not_decrypt() {
        let response = seed_cipher(&client_with_new_account().await, false);

        let result = client_with_new_account()
            .await
            .vault_crypto()
            .decrypt_cipher(response);

        assert!(matches!(result, Err(VaultCryptoError::DecryptionFailed)));
    }
}
