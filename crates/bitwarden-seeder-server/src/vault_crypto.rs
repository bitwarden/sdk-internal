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
    FromClient, OrganizationId, client::internal::InternalClient,
    key_management::SymmetricKeySlotId,
};
use bitwarden_crypto::{CryptoError, Decryptable, EncString};
use bitwarden_vault::{
    AttachmentEncryptResult, AttachmentView, AttachmentsClient, Cipher, CipherView, EncryptMode,
    Folder, FolderAddEditRequest, FolderView, VaultClientExt, decrypt_cipher, encrypt_attachment,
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
    attachments: AttachmentsClient,
}

/// An attachment to encrypt.
#[derive(uniffi::Record)]
pub struct AttachmentEncryptRequest {
    /// The organization that owns the cipher, or `None` for a personal cipher.
    pub organization_id: Option<OrganizationId>,
    /// The wrapped cipher key, or `None` if the cipher has no cipher key.
    pub wrapped_cipher_key: Option<EncString>,
    /// The attachment. The encryption sets its key and size.
    pub attachment: AttachmentView,
    /// The contents of the file.
    pub contents: Vec<u8>,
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
    /// The loaded key does not unwrap the cipher key.
    #[error("The cipher key could not be unwrapped with the loaded key")]
    CipherKeyUnwrapFailed,
    /// The SDK could not encrypt the data with the loaded key.
    #[error("The data could not be encrypted")]
    EncryptionFailed,
    /// The server response has missing or malformed fields.
    #[error("The server response could not be parsed")]
    InvalidResponse,
    /// The loaded keys do not decrypt the data.
    #[error("The data could not be decrypted with the loaded keys")]
    DecryptionFailed,
    /// The cipher has no readable attachment with the id.
    #[error("The attachment could not be found in the cipher")]
    AttachmentNotFound,
    /// The format of the cipher always has attachment keys.
    #[error("The attachment must be encrypted with an attachment key")]
    AttachmentKeyRequired,
}

#[uniffi::export]
impl SeederClient {
    /// Vault encryption and decryption operations.
    pub fn vault_crypto(&self) -> VaultCryptoClient {
        VaultCryptoClient {
            internal: self.0.internal.clone(),
            collections: CollectionsClient::from_client(&self.0),
            attachments: self.0.vault().attachments(),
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

    /// Encrypts an attachment, by default with its own attachment key.
    ///
    /// The formats are:
    /// - v2: the cipher key wraps the attachment key.
    /// - v1: the cipher has no cipher key, so the user or organization key wraps the attachment
    ///   key.
    /// - v0: `use_attachment_key` is false, and the user or organization key encrypts the contents
    ///   directly. The cipher can have a cipher key, which then encrypts only the file name.
    ///   Clients create this state when they add a cipher key to an old cipher.
    ///
    /// Blob-encrypted ciphers have only v2 attachments.
    #[uniffi::method(default(use_attachment_key = true))]
    pub fn encrypt_attachment(
        &self,
        request: AttachmentEncryptRequest,
        use_attachment_key: bool,
    ) -> Result<AttachmentEncryptResult, VaultCryptoError> {
        let key = match request.organization_id {
            Some(organization_id) => SymmetricKeySlotId::Organization(organization_id),
            None => SymmetricKeySlotId::User,
        };
        let mut ctx = self.internal.get_key_store().context();
        if !ctx.has_symmetric_key(key) {
            return Err(match request.organization_id {
                Some(_) => VaultCryptoError::MissingOrganizationKey,
                None => VaultCryptoError::MissingUserKey,
            });
        }
        if should_use_blob_encryption(&ctx, request.organization_id) {
            if request.wrapped_cipher_key.is_none() {
                return Err(VaultCryptoError::CipherKeyRequired);
            }
            if !use_attachment_key {
                return Err(VaultCryptoError::AttachmentKeyRequired);
            }
        }
        let cipher_key = match request.wrapped_cipher_key {
            Some(wrapped_cipher_key) => ctx
                .unwrap_symmetric_key(key, &wrapped_cipher_key)
                .map_err(|_| VaultCryptoError::CipherKeyUnwrapFailed)?,
            None => key,
        };

        encrypt_attachment(
            &mut ctx,
            cipher_key,
            request.attachment,
            &request.contents,
            (!use_attachment_key).then_some(key),
        )
        .map_err(|_| VaultCryptoError::EncryptionFailed)
    }

    /// Decrypts the contents of an attachment.
    pub fn decrypt_attachment(
        &self,
        response: CipherDetailsResponseModel,
        attachment_id: String,
        contents: Vec<u8>,
    ) -> Result<Vec<u8>, VaultCryptoError> {
        let cipher = Cipher::try_from(response).map_err(|_| VaultCryptoError::InvalidResponse)?;
        let attachment = decrypt_cipher(self.internal.get_key_store(), cipher.clone(), true)
            .map_err(|_| VaultCryptoError::DecryptionFailed)?
            .attachments
            .into_iter()
            .flatten()
            .find(|attachment| attachment.id.as_ref() == Some(&attachment_id))
            .ok_or(VaultCryptoError::AttachmentNotFound)?;
        self.attachments
            .decrypt_buffer(cipher, attachment, &contents)
            .map_err(|_| VaultCryptoError::DecryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_collections::collection::CollectionType;
    use bitwarden_core::key_management::BLOB_SECURITY_VERSION;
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

    fn attachment_request(
        organization_id: Option<OrganizationId>,
        wrapped_cipher_key: Option<&str>,
    ) -> AttachmentEncryptRequest {
        AttachmentEncryptRequest {
            organization_id,
            wrapped_cipher_key: wrapped_cipher_key.map(|key| key.parse().unwrap()),
            attachment: AttachmentView {
                id: Some("attachment".to_string()),
                url: None,
                size: None,
                size_name: None,
                file_name: Some("file.txt".to_string()),
                key: None,
            },
            contents: b"contents".to_vec(),
        }
    }

    #[tokio::test]
    async fn encrypted_attachment_decrypts() {
        let client = client_with_new_account().await;
        let vault_crypto = client.vault_crypto();

        for (use_cipher_key, use_attachment_key) in
            [(true, true), (true, false), (false, true), (false, false)]
        {
            let mut response = seed_cipher(&client, use_cipher_key);
            let encrypted = vault_crypto
                .encrypt_attachment(
                    attachment_request(None, response.key.as_deref()),
                    use_attachment_key,
                )
                .unwrap();
            assert_eq!(encrypted.attachment.key.is_some(), use_attachment_key);
            response.attachments =
                Some(serde_json::from_value(json!([encrypted.attachment])).unwrap());

            let cipher = vault_crypto.decrypt_cipher(response.clone()).unwrap();
            assert_eq!(
                cipher.attachments.unwrap()[0].file_name.as_deref(),
                Some("file.txt")
            );
            let contents = vault_crypto
                .decrypt_attachment(response, "attachment".to_string(), encrypted.contents)
                .unwrap();
            assert_eq!(contents, b"contents");
        }
    }

    #[tokio::test]
    async fn attachment_of_another_account_is_not_found() {
        let client = client_with_new_account().await;
        let other_client = client_with_new_account().await;
        let vault_crypto = client.vault_crypto();
        let encrypted = other_client
            .vault_crypto()
            .encrypt_attachment(attachment_request(None, None), true)
            .unwrap();
        let mut response = seed_cipher(&client, false);
        response.attachments = Some(serde_json::from_value(json!([encrypted.attachment])).unwrap());

        let result =
            vault_crypto.decrypt_attachment(response, "attachment".to_string(), encrypted.contents);

        assert!(matches!(result, Err(VaultCryptoError::AttachmentNotFound)));
    }

    #[tokio::test]
    async fn attachment_that_is_not_in_the_cipher_is_not_found() {
        let client = client_with_new_account().await;

        let result = client.vault_crypto().decrypt_attachment(
            seed_cipher(&client, true),
            "attachment".to_string(),
            Vec::new(),
        );

        assert!(matches!(result, Err(VaultCryptoError::AttachmentNotFound)));
    }

    #[tokio::test]
    async fn attachment_of_a_blob_encrypted_cipher_requires_both_keys() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let cipher_key = seed_cipher(&client, true).key;
        let cipher_key = cipher_key.as_deref();
        client
            .0
            .internal
            .get_key_store()
            .set_security_state_version(BLOB_SECURITY_VERSION);
        let encrypt = |organization_id, cipher_key, use_attachment_key| {
            client.vault_crypto().encrypt_attachment(
                attachment_request(organization_id, cipher_key),
                use_attachment_key,
            )
        };

        assert!(encrypt(None, cipher_key, true).is_ok());
        assert!(matches!(
            encrypt(None, cipher_key, false),
            Err(VaultCryptoError::AttachmentKeyRequired)
        ));
        assert!(matches!(
            encrypt(None, None, true),
            Err(VaultCryptoError::CipherKeyRequired)
        ));
        // Organization ciphers do not use blob encryption.
        assert!(encrypt(Some(organization_id), None, false).is_ok());
    }
}
