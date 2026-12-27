use bitwarden_access_token_crypto::{AccessTokenKeyMaterial, KeyPurpose};
use bitwarden_api_api::models::{
    AccessTokenCreateRequestModel, ProjectCreateRequestModel, SecretCreateRequestModel,
    ServiceAccountCreateRequestModel,
};
use bitwarden_core::{
    OrganizationId,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::{CryptoError, KeyStore, PrimitiveEncryptable};
use bitwarden_encoding::B64;
use bitwarden_sm::{
    projects::{ProjectCreateRequest, encrypt_project},
    secrets::{SecretCreateRequest, encrypt_secret},
    service_accounts::{ServiceAccountCreateRequest, encrypt_service_account},
};
use thiserror::Error;

use crate::SeederClient;

/// Encrypts Secrets Manager data with the key of its organization.
#[derive(uniffi::Object)]
pub struct SecretsManagerEncryptionClient {
    key_store: KeyStore<KeySlotIds>,
}

/// A new Secrets Manager access token.
#[derive(uniffi::Record)]
pub struct AccessTokenResponse {
    /// The request that creates the access token on the server.
    pub request: AccessTokenCreateRequestModel,
    /// The encryption key of the access token, which is the last part of the token string
    /// `0.<api key id>.<client secret>:<encryption key>`. The server must not store it.
    pub encryption_key: B64,
}

/// Errors that can occur when encrypting Secrets Manager data.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum SecretsManagerEncryptionError {
    /// The client has no key for the organization.
    #[error("The organization keys must be loaded first")]
    MissingOrganizationKey,
    /// The SDK could not encrypt the data with the loaded key.
    #[error("The data could not be encrypted")]
    EncryptionFailed,
}

impl From<CryptoError> for SecretsManagerEncryptionError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::MissingKeyId(_) => Self::MissingOrganizationKey,
            _ => Self::EncryptionFailed,
        }
    }
}

#[uniffi::export]
impl SeederClient {
    /// Secrets Manager encryption operations. The keys of the organization must be loaded.
    pub fn secrets_manager_encryption(&self) -> SecretsManagerEncryptionClient {
        SecretsManagerEncryptionClient {
            key_store: self.0.internal.get_key_store().clone(),
        }
    }
}

#[uniffi::export]
impl SecretsManagerEncryptionClient {
    /// Encrypts a request to create a secret.
    pub fn encrypt_secret(
        &self,
        request: SecretCreateRequest,
    ) -> Result<SecretCreateRequestModel, SecretsManagerEncryptionError> {
        let key = SymmetricKeySlotId::Organization(OrganizationId::new(request.organization_id));
        Ok(encrypt_secret(
            &mut self.key_store.context(),
            key,
            &request,
        )?)
    }

    /// Encrypts a request to create a project.
    pub fn encrypt_project(
        &self,
        request: ProjectCreateRequest,
    ) -> Result<ProjectCreateRequestModel, SecretsManagerEncryptionError> {
        let key = SymmetricKeySlotId::Organization(OrganizationId::new(request.organization_id));
        Ok(encrypt_project(
            &mut self.key_store.context(),
            key,
            &request,
        )?)
    }

    /// Encrypts a request to create a service account.
    pub fn encrypt_service_account(
        &self,
        request: ServiceAccountCreateRequest,
    ) -> Result<ServiceAccountCreateRequestModel, SecretsManagerEncryptionError> {
        let key = SymmetricKeySlotId::Organization(OrganizationId::new(request.organization_id));
        Ok(encrypt_service_account(
            &mut self.key_store.context(),
            key,
            &request,
        )?)
    }

    /// Makes an access token that gives a service account access to the organization key.
    pub fn make_access_token(
        &self,
        organization_id: OrganizationId,
        name: String,
    ) -> Result<AccessTokenResponse, SecretsManagerEncryptionError> {
        let key = SymmetricKeySlotId::Organization(organization_id);
        let mut ctx = self.key_store.context();
        let name = name.encrypt(&mut ctx, key)?.to_string();
        let material = AccessTokenKeyMaterial::make(&mut ctx, key, KeyPurpose::SecretsManager)
            .map_err(|_| SecretsManagerEncryptionError::EncryptionFailed)?;

        Ok(AccessTokenResponse {
            request: AccessTokenCreateRequestModel {
                name,
                encrypted_payload: material.encrypted_payload.to_string(),
                key: material.key.to_string(),
                expire_at: None,
            },
            encryption_key: B64::from(material.into_seed().as_bytes().as_slice()),
        })
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_access_token_crypto::{AccessTokenKey, AccessTokenSeed};
    use bitwarden_crypto::{Decryptable, EncString};

    use super::*;
    use crate::key_creation::tests::{client_with_new_account, load_new_organization};

    #[tokio::test]
    async fn encrypted_data_decrypts_with_the_organization_key() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let secrets_manager = client.secrets_manager_encryption();

        let secret = secrets_manager
            .encrypt_secret(SecretCreateRequest {
                organization_id: organization_id.into(),
                key: "Secret".to_string(),
                value: "value".to_string(),
                note: "note".to_string(),
                project_ids: None,
            })
            .unwrap();
        let project = secrets_manager
            .encrypt_project(ProjectCreateRequest {
                organization_id: organization_id.into(),
                name: "Project".to_string(),
            })
            .unwrap();
        let service_account = secrets_manager
            .encrypt_service_account(ServiceAccountCreateRequest {
                organization_id: organization_id.into(),
                name: "Service account".to_string(),
            })
            .unwrap();

        let mut ctx = client.0.internal.get_key_store().context();
        let key = SymmetricKeySlotId::Organization(organization_id);
        for (encrypted, expected) in [
            (secret.key, "Secret"),
            (secret.value, "value"),
            (secret.note, "note"),
            (project.name, "Project"),
            (service_account.name, "Service account"),
        ] {
            let encrypted: EncString = encrypted.parse().unwrap();
            let decrypted: String = encrypted.decrypt(&mut ctx, key).unwrap();
            assert_eq!(decrypted, expected);
        }
    }

    #[tokio::test]
    async fn access_token_opens_the_organization_key() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let secrets_manager = client.secrets_manager_encryption();

        let response = secrets_manager
            .make_access_token(organization_id, "Token".to_string())
            .unwrap();

        // A client that has only the token decrypts the name with the key from the payload.
        let key = SymmetricKeySlotId::Organization(organization_id);
        let key_store = KeyStore::<KeySlotIds>::default();
        let mut ctx = key_store.context_mut();
        let seed = AccessTokenSeed::try_from(response.encryption_key.as_bytes()).unwrap();
        AccessTokenKey::derive(&seed, KeyPurpose::SecretsManager)
            .open_payload(&mut ctx, &response.request.encrypted_payload, key)
            .unwrap();
        let name: EncString = response.request.name.parse().unwrap();
        let name: String = name.decrypt(&mut ctx, key).unwrap();
        assert_eq!(name, "Token");
    }
}
