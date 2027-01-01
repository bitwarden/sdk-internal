use bitwarden_api_api::models::ProjectCreateRequestModel;
use bitwarden_core::{
    OrganizationId,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::{CryptoError, KeyStoreContext, PrimitiveEncryptable};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use crate::{
    SecretsManagerClient,
    error::{SecretsManagerError, validate_only_whitespaces},
    projects::ProjectResponse,
};

#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema, Validate)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectCreateRequest {
    /// Organization where the project will be created
    pub organization_id: Uuid,
    #[validate(length(min = 1, max = 500), custom(function = validate_only_whitespaces))]
    pub name: String,
}

/// Encrypts a request to create a project with the organization key.
pub fn encrypt_project(
    ctx: &mut KeyStoreContext<KeySlotIds>,
    key: SymmetricKeySlotId,
    input: &ProjectCreateRequest,
) -> Result<ProjectCreateRequestModel, CryptoError> {
    Ok(ProjectCreateRequestModel {
        name: input.name.clone().trim().encrypt(ctx, key)?.to_string(),
    })
}

pub(crate) async fn create_project(
    client: &SecretsManagerClient,
    input: &ProjectCreateRequest,
) -> Result<ProjectResponse, SecretsManagerError> {
    let client = client.client();
    input.validate()?;

    let key_store = client.internal.get_key_store();
    let key = SymmetricKeySlotId::Organization(OrganizationId::new(input.organization_id));

    let project = Some(encrypt_project(&mut key_store.context(), key, input)?);

    let config = client.internal.get_api_configurations();
    let res = config
        .api_client
        .projects_api()
        .create(input.organization_id, project)
        .await?;

    ProjectResponse::process_response(res, &mut key_store.context())
}

#[cfg(test)]
mod tests {
    use bitwarden_core::key_management::create_test_crypto_with_user_and_org_key;
    use bitwarden_crypto::{Decryptable, EncString, SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::*;

    #[test]
    fn test_encrypt_project_trims_name() {
        let organization_id = OrganizationId::new(Uuid::new_v4());
        let key_store = create_test_crypto_with_user_and_org_key(
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            organization_id,
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
        );

        let organization_key = SymmetricKeySlotId::Organization(organization_id);
        let mut ctx = key_store.context();

        let request = encrypt_project(
            &mut ctx,
            organization_key,
            &ProjectCreateRequest {
                organization_id: organization_id.into(),
                name: " project ".into(),
            },
        )
        .unwrap();

        let name: EncString = request.name.parse().unwrap();
        let name: String = name.decrypt(&mut ctx, organization_key).unwrap();
        assert_eq!(name, "project");
    }

    async fn create_project(name: String) -> Result<ProjectResponse, SecretsManagerError> {
        let input = ProjectCreateRequest {
            organization_id: Uuid::new_v4(),
            name,
        };

        super::create_project(&SecretsManagerClient::new(None), &input).await
    }

    #[tokio::test]
    async fn test_create_project_request_name_empty_string() {
        let response = create_project("".into()).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "name must not be empty"
        );
    }

    #[tokio::test]
    async fn test_create_project_request_name_all_whitespaces_space() {
        let response = create_project(" ".into()).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "name must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_project_request_name_all_whitespaces_tab() {
        let response = create_project("\t".into()).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "name must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_project_request_name_all_whitespaces_newline() {
        let response = create_project("\n".into()).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "name must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_project_request_name_all_whitespaces_combined() {
        let response = create_project(" \t\n".into()).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "name must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_project_request_name_501_character_length() {
        let response = create_project("a".repeat(501)).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "name must not exceed 500 characters in length"
        );
    }
}
