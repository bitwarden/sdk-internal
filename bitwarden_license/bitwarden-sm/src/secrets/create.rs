use bitwarden_api_api::models::SecretCreateRequestModel;
use bitwarden_core::key_management::{KeySlotIds, SymmetricKeySlotId};
use bitwarden_crypto::{CryptoError, KeyStoreContext, PrimitiveEncryptable};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use crate::{
    SecretsManagerClient,
    error::{SecretsManagerError, validate_only_whitespaces},
    secrets::SecretResponse,
};

#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema, Validate)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretCreateRequest {
    /// Organization where the secret will be created
    pub organization_id: Uuid,

    #[validate(length(min = 1, max = 500), custom(function = validate_only_whitespaces))]
    pub key: String,
    #[validate(length(min = 1, max = 25_000))]
    pub value: String,
    #[validate(length(max = 7_000), custom(function = validate_only_whitespaces))]
    pub note: String,

    /// IDs of the projects that this secret will belong to
    pub project_ids: Option<Vec<Uuid>>,
}

/// Encrypts a request to create a secret with the organization key.
pub fn encrypt_secret(
    ctx: &mut KeyStoreContext<KeySlotIds>,
    key: SymmetricKeySlotId,
    input: &SecretCreateRequest,
) -> Result<SecretCreateRequestModel, CryptoError> {
    Ok(SecretCreateRequestModel {
        key: input.key.clone().trim().encrypt(ctx, key)?.to_string(),
        value: input.value.clone().encrypt(ctx, key)?.to_string(),
        note: input.note.clone().trim().encrypt(ctx, key)?.to_string(),
        project_ids: input.project_ids.clone(),
        access_policies_requests: None,
    })
}

pub(crate) async fn create_secret(
    client: &SecretsManagerClient,
    input: &SecretCreateRequest,
) -> Result<SecretResponse, SecretsManagerError> {
    let core_client = client.client();
    input.validate()?;

    let key_store = core_client.internal.get_key_store();
    let organization_id = client
        .get_access_token_organization()
        .expect("Access token isn't associated with an organization");

    let key = SymmetricKeySlotId::Organization(organization_id);

    let secret = Some(encrypt_secret(&mut key_store.context(), key, input)?);

    let config = core_client.internal.get_api_configurations();
    let res = config
        .api_client
        .secrets_api()
        .create(organization_id.into(), secret)
        .await?;

    SecretResponse::process_response(res, &mut key_store.context())
}

#[cfg(test)]
mod tests {
    use bitwarden_core::{
        OrganizationId, key_management::create_test_crypto_with_user_and_org_key,
    };
    use bitwarden_crypto::{Decryptable, EncString, SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::*;

    #[test]
    fn test_encrypt_secret_trims_key_and_note() {
        let organization_id = OrganizationId::new(Uuid::new_v4());
        let key_store = create_test_crypto_with_user_and_org_key(
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            organization_id,
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
        );

        let organization_key = SymmetricKeySlotId::Organization(organization_id);
        let mut ctx = key_store.context();

        let request = encrypt_secret(
            &mut ctx,
            organization_key,
            &SecretCreateRequest {
                organization_id: organization_id.into(),
                key: " key ".into(),
                value: " value ".into(),
                note: " note ".into(),
                project_ids: None,
            },
        )
        .unwrap();

        let [key, value, note] = [request.key, request.value, request.note].map(|encrypted| {
            let encrypted: EncString = encrypted.parse().unwrap();
            let decrypted: String = encrypted.decrypt(&mut ctx, organization_key).unwrap();
            decrypted
        });
        assert_eq!(key, "key");
        assert_eq!(value, " value ");
        assert_eq!(note, "note");
    }

    async fn create_secret(
        key: Option<String>,
        value: Option<String>,
        note: Option<String>,
    ) -> Result<SecretResponse, SecretsManagerError> {
        let input = SecretCreateRequest {
            organization_id: Uuid::new_v4(),
            key: key.unwrap_or_else(|| "test key".into()),
            value: value.unwrap_or_else(|| "test value".into()),
            note: note.unwrap_or_else(|| "test note".into()),
            project_ids: Some(vec![Uuid::new_v4()]),
        };

        super::create_secret(&SecretsManagerClient::new(None), &input).await
    }

    #[tokio::test]
    async fn test_create_secret_request_key_empty_string() {
        let response = create_secret(Some("".into()), None, None).await;
        assert!(response.is_err());
        assert_eq!(response.err().unwrap().to_string(), "key must not be empty");
    }

    #[tokio::test]
    async fn test_create_secret_request_key_all_whitespaces_space() {
        let response = create_secret(Some(" ".into()), None, None).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "key must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_secret_request_key_all_whitespaces_tab() {
        let response = create_secret(Some("\t".into()), None, None).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "key must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_secret_request_key_all_whitespaces_newline() {
        let response = create_secret(Some("\n".into()), None, None).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "key must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_secret_request_key_all_whitespaces_combined() {
        let response = create_secret(Some(" \t\n".into()), None, None).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "key must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_secret_request_key_501_character_length() {
        let response = create_secret(Some("a".repeat(501)), None, None).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "key must not exceed 500 characters in length"
        );
    }

    #[tokio::test]
    async fn test_create_secret_request_value_empty_string() {
        let response = create_secret(None, Some("".into()), None).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "value must not be empty"
        );
    }

    #[tokio::test]
    async fn test_create_secret_request_value_25001_character_length() {
        let response = create_secret(None, Some("a".repeat(25001)), None).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "value must not exceed 25000 characters in length"
        );
    }

    #[tokio::test]
    async fn test_create_secret_request_note_all_whitespaces_space() {
        let response = create_secret(None, None, Some(" ".into())).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "note must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_secret_request_note_all_whitespaces_tab() {
        let response = create_secret(None, None, Some("\t".into())).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "note must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_secret_request_note_all_whitespaces_newline() {
        let response = create_secret(None, None, Some("\n".into())).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "note must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_secret_request_note_all_whitespaces_combined() {
        let response = create_secret(None, None, Some(" \t\n".into())).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "note must not contain only whitespaces"
        );
    }

    #[tokio::test]
    async fn test_create_secret_request_note_7001_character_length() {
        let response = create_secret(None, None, Some("a".repeat(7001))).await;
        assert!(response.is_err());
        assert_eq!(
            response.err().unwrap().to_string(),
            "note must not exceed 7000 characters in length"
        );
    }
}
