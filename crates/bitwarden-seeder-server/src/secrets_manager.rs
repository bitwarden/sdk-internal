use bitwarden_access_token_crypto::{AccessTokenKeyMaterial, KeyPurpose};
use bitwarden_api_api::models::{
    AccessTokenCreateRequestModel, ProjectCreateRequestModel, ProjectResponseModel,
    SecretCreateRequestModel, SecretResponseModel, ServiceAccountCreateRequestModel,
    ServiceAccountResponseModel,
};
use bitwarden_core::{
    OrganizationId,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::{CryptoError, KeyStore, PrimitiveEncryptable};
use bitwarden_encoding::B64;
use bitwarden_sm::{
    SecretsManagerError,
    projects::{ProjectCreateRequest, ProjectResponse, encrypt_project},
    secrets::{SecretCreateRequest, SecretResponse, encrypt_secret},
    service_accounts::{
        ServiceAccountCreateRequest, ServiceAccountResponse, encrypt_service_account,
    },
};
use thiserror::Error;

use crate::SeederClient;

/// Encrypts and decrypts Secrets Manager data with the key of its organization.
///
/// The decryption takes the response that the server sends to a client.
#[derive(uniffi::Object)]
pub struct SecretsManagerCryptoClient {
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

/// Errors that can occur when encrypting or decrypting Secrets Manager data.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum SecretsManagerCryptoError {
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

impl From<CryptoError> for SecretsManagerCryptoError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::MissingKeyId(_) => Self::MissingOrganizationKey,
            _ => Self::EncryptionFailed,
        }
    }
}

impl From<SecretsManagerError> for SecretsManagerCryptoError {
    fn from(error: SecretsManagerError) -> Self {
        match error {
            SecretsManagerError::Crypto(_) => Self::DecryptionFailed,
            _ => Self::InvalidResponse,
        }
    }
}

#[uniffi::export]
impl SeederClient {
    /// Secrets Manager encryption and decryption operations. The keys of the organization must be
    /// loaded.
    pub fn secrets_manager_crypto(&self) -> SecretsManagerCryptoClient {
        SecretsManagerCryptoClient {
            key_store: self.0.internal.get_key_store().clone(),
        }
    }
}

#[uniffi::export]
impl SecretsManagerCryptoClient {
    /// Encrypts a request to create a secret.
    pub fn encrypt_secret(
        &self,
        request: SecretCreateRequest,
    ) -> Result<SecretCreateRequestModel, SecretsManagerCryptoError> {
        let key = SymmetricKeySlotId::Organization(OrganizationId::new(request.organization_id));
        Ok(encrypt_secret(
            &mut self.key_store.context(),
            key,
            &request,
        )?)
    }

    /// Decrypts a secret.
    pub fn decrypt_secret(
        &self,
        response: SecretResponseModel,
    ) -> Result<SecretResponse, SecretsManagerCryptoError> {
        Ok(SecretResponse::process_response(
            response,
            &mut self.key_store.context(),
        )?)
    }

    /// Encrypts a request to create a project.
    pub fn encrypt_project(
        &self,
        request: ProjectCreateRequest,
    ) -> Result<ProjectCreateRequestModel, SecretsManagerCryptoError> {
        let key = SymmetricKeySlotId::Organization(OrganizationId::new(request.organization_id));
        Ok(encrypt_project(
            &mut self.key_store.context(),
            key,
            &request,
        )?)
    }

    /// Decrypts a project.
    pub fn decrypt_project(
        &self,
        response: ProjectResponseModel,
    ) -> Result<ProjectResponse, SecretsManagerCryptoError> {
        Ok(ProjectResponse::process_response(
            response,
            &mut self.key_store.context(),
        )?)
    }

    /// Encrypts a request to create a service account.
    pub fn encrypt_service_account(
        &self,
        request: ServiceAccountCreateRequest,
    ) -> Result<ServiceAccountCreateRequestModel, SecretsManagerCryptoError> {
        let key = SymmetricKeySlotId::Organization(OrganizationId::new(request.organization_id));
        Ok(encrypt_service_account(
            &mut self.key_store.context(),
            key,
            &request,
        )?)
    }

    /// Decrypts a service account.
    pub fn decrypt_service_account(
        &self,
        response: ServiceAccountResponseModel,
    ) -> Result<ServiceAccountResponse, SecretsManagerCryptoError> {
        Ok(ServiceAccountResponse::process_response(
            response,
            &mut self.key_store.context(),
        )?)
    }

    /// Makes an access token that gives a service account access to the organization key.
    pub fn make_access_token(
        &self,
        organization_id: OrganizationId,
        name: String,
    ) -> Result<AccessTokenResponse, SecretsManagerCryptoError> {
        let key = SymmetricKeySlotId::Organization(organization_id);
        let mut ctx = self.key_store.context();
        let name = name.encrypt(&mut ctx, key)?.to_string();
        let material = AccessTokenKeyMaterial::make(&mut ctx, key, KeyPurpose::SecretsManager)
            .map_err(|_| SecretsManagerCryptoError::EncryptionFailed)?;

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
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::key_creation::tests::{client_with_new_account, load_new_organization};

    #[tokio::test]
    async fn encrypted_secrets_manager_data_decrypts() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let secrets_manager = client.secrets_manager_crypto();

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

        let server_fields = json!({
            "id": Uuid::new_v4(),
            "organizationId": organization_id,
            "creationDate": "2026-01-01T00:00:00Z",
            "revisionDate": "2026-01-01T00:00:00Z",
        });
        let secret = secrets_manager
            .decrypt_secret(SecretResponseModel {
                key: Some(secret.key),
                value: Some(secret.value),
                note: Some(secret.note),
                ..serde_json::from_value(server_fields.clone()).unwrap()
            })
            .unwrap();
        let project = secrets_manager
            .decrypt_project(ProjectResponseModel {
                name: Some(project.name),
                ..serde_json::from_value(server_fields.clone()).unwrap()
            })
            .unwrap();
        let service_account = secrets_manager
            .decrypt_service_account(ServiceAccountResponseModel {
                name: Some(service_account.name),
                ..serde_json::from_value(server_fields).unwrap()
            })
            .unwrap();

        assert_eq!(secret.key, "Secret");
        assert_eq!(secret.value, "value");
        assert_eq!(secret.note, "note");
        assert_eq!(project.name, "Project");
        assert_eq!(service_account.name, "Service account");
    }

    #[tokio::test]
    async fn data_of_another_organization_does_not_decrypt() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let other_organization_id = load_new_organization(&client).await;
        let secrets_manager = client.secrets_manager_crypto();
        let name = secrets_manager
            .encrypt_project(ProjectCreateRequest {
                organization_id: organization_id.into(),
                name: "Project".to_string(),
            })
            .unwrap()
            .name;

        let response = json!({
            "id": Uuid::new_v4(),
            "organizationId": other_organization_id,
            "name": name,
            "key": name,
            "value": name,
            "note": name,
            "creationDate": "2026-01-01T00:00:00Z",
            "revisionDate": "2026-01-01T00:00:00Z",
        });
        let secret =
            secrets_manager.decrypt_secret(serde_json::from_value(response.clone()).unwrap());
        let project =
            secrets_manager.decrypt_project(serde_json::from_value(response.clone()).unwrap());
        let service_account =
            secrets_manager.decrypt_service_account(serde_json::from_value(response).unwrap());

        assert!(matches!(
            secret,
            Err(SecretsManagerCryptoError::DecryptionFailed)
        ));
        assert!(matches!(
            project,
            Err(SecretsManagerCryptoError::DecryptionFailed)
        ));
        assert!(matches!(
            service_account,
            Err(SecretsManagerCryptoError::DecryptionFailed)
        ));
    }

    #[tokio::test]
    async fn access_token_opens_the_organization_key() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let secrets_manager = client.secrets_manager_crypto();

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
