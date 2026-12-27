use std::sync::Arc;

use bitwarden_api_api::models::{CipherRequestModel, FolderRequestModel};
use bitwarden_collections::{
    collection::{Collection, CollectionView},
    collection_client::CollectionsClient,
    error::CollectionEncryptError,
};
use bitwarden_core::{
    FromClient, OrganizationId, client::internal::InternalClient,
    key_management::SymmetricKeySlotId,
};
use bitwarden_crypto::{CryptoError, EncString};
use bitwarden_vault::{
    AttachmentEncryptResult, AttachmentView, CipherView, EncryptMode, FolderAddEditRequest,
    encrypt_attachment, encrypt_cipher_request, should_use_blob_encryption,
};
use thiserror::Error;

use crate::SeederClient;

/// Encrypts vault data with the loaded keys.
#[derive(uniffi::Object)]
pub struct VaultEncryptionClient {
    internal: Arc<InternalClient>,
    collections: CollectionsClient,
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

/// Errors that can occur when encrypting vault data.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum VaultEncryptionError {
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
}

#[uniffi::export]
impl SeederClient {
    /// Vault encryption operations.
    pub fn vault_encryption(&self) -> VaultEncryptionClient {
        VaultEncryptionClient {
            internal: self.0.internal.clone(),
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
        self.internal
            .get_key_store()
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
    ) -> Result<CipherRequestModel, VaultEncryptionError> {
        let user_id = self
            .internal
            .get_user_id()
            .ok_or(VaultEncryptionError::MissingUserId)?;
        let key_store = self.internal.get_key_store();
        let organization_id = cipher.organization_id;

        let use_blob = should_use_blob_encryption(&key_store.context(), organization_id);
        let mode = match (use_blob, use_cipher_key) {
            (true, true) => EncryptMode::Blob(cipher),
            (true, false) => return Err(VaultEncryptionError::CipherKeyRequired),
            (false, true) => EncryptMode::Legacy(cipher),
            (false, false) => EncryptMode::LegacyWithoutCipherKey(cipher),
        };

        encrypt_cipher_request(key_store, user_id, mode).map_err(|error| match error {
            CryptoError::MissingKeyId(_) if organization_id.is_some() => {
                VaultEncryptionError::MissingOrganizationKey
            }
            CryptoError::MissingKeyId(_) => VaultEncryptionError::MissingUserKey,
            _ => VaultEncryptionError::EncryptionFailed,
        })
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
    #[uniffi::method(default(use_attachment_key = true))]
    pub fn encrypt_attachment(
        &self,
        request: AttachmentEncryptRequest,
        use_attachment_key: bool,
    ) -> Result<AttachmentEncryptResult, VaultEncryptionError> {
        let key = match request.organization_id {
            Some(organization_id) => SymmetricKeySlotId::Organization(organization_id),
            None => SymmetricKeySlotId::User,
        };
        let mut ctx = self.internal.get_key_store().context();
        if !ctx.has_symmetric_key(key) {
            return Err(match request.organization_id {
                Some(_) => VaultEncryptionError::MissingOrganizationKey,
                None => VaultEncryptionError::MissingUserKey,
            });
        }
        let cipher_key = match request.wrapped_cipher_key {
            Some(wrapped_cipher_key) => ctx
                .unwrap_symmetric_key(key, &wrapped_cipher_key)
                .map_err(|_| VaultEncryptionError::CipherKeyUnwrapFailed)?,
            None => key,
        };

        encrypt_attachment(
            &mut ctx,
            cipher_key,
            request.attachment,
            &request.contents,
            (!use_attachment_key).then_some(key),
        )
        .map_err(|_| VaultEncryptionError::EncryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_collections::collection::CollectionType;
    use bitwarden_crypto::{Decryptable, SymmetricKeyAlgorithm};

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
            .vault_encryption()
            .encrypt_cipher(cipher.clone(), true)
            .unwrap();
        let request_without_cipher_key = client
            .vault_encryption()
            .encrypt_cipher(cipher, false)
            .unwrap();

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

    #[tokio::test]
    async fn encrypted_attachment_decrypts_with_the_key_of_its_format() {
        let client = client_with_new_account().await;
        let mut ctx = client.0.internal.get_key_store().context();
        let user_key = SymmetricKeySlotId::User;
        let cipher_key = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let wrapped_cipher_key = ctx.wrap_symmetric_key(user_key, cipher_key).unwrap();

        for (wrapped_cipher_key, key, use_attachment_key) in [
            (Some(wrapped_cipher_key.clone()), cipher_key, true),
            (Some(wrapped_cipher_key), cipher_key, false),
            (None, user_key, true),
            (None, user_key, false),
        ] {
            let result = client
                .vault_encryption()
                .encrypt_attachment(
                    AttachmentEncryptRequest {
                        organization_id: None,
                        wrapped_cipher_key,
                        attachment: AttachmentView {
                            id: None,
                            url: None,
                            size: None,
                            size_name: None,
                            file_name: Some("file.txt".to_string()),
                            key: None,
                        },
                        contents: b"contents".to_vec(),
                    },
                    use_attachment_key,
                )
                .unwrap();

            let attachment: AttachmentView = result.attachment.decrypt(&mut ctx, key).unwrap();
            assert_eq!(attachment.file_name.as_deref(), Some("file.txt"));
            assert_eq!(attachment.key.is_some(), use_attachment_key);
            let contents_key = match attachment.key {
                Some(attachment_key) => ctx.add_local_symmetric_key(attachment_key),
                None => user_key,
            };
            let contents: Vec<u8> = EncString::from_buffer(&result.contents)
                .unwrap()
                .decrypt(&mut ctx, contents_key)
                .unwrap();
            assert_eq!(contents, b"contents");
        }
    }
}
