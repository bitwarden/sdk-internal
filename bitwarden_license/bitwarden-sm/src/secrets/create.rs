use bitwarden_api_api::models::SecretCreateRequestModel;
use bitwarden_core::OrganizationId;
use bitwarden_crypto::PrimitiveEncryptable;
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

pub(crate) async fn create_secret(
    client: &SecretsManagerClient,
    input: &SecretCreateRequest,
) -> Result<SecretResponse, SecretsManagerError> {
    let core_client = client.client();
    input.validate()?;

    let key_store = core_client.internal.get_key_store();
    // Access token logins have always created secrets in the token's organization, regardless of
    // the request. Keep that for existing callers; only member logins use the request's
    // organization.
    let organization_id = client
        .get_access_token_organization()
        .unwrap_or_else(|| OrganizationId::new(input.organization_id));
    let key = client.require_org_key(organization_id)?;

    let secret = {
        let mut ctx = key_store.context();
        Some(SecretCreateRequestModel {
            key: input.key.clone().trim().encrypt(&mut ctx, key)?.to_string(),
            value: input.value.clone().encrypt(&mut ctx, key)?.to_string(),
            note: input
                .note
                .clone()
                .trim()
                .encrypt(&mut ctx, key)?
                .to_string(),
            project_ids: input.project_ids.clone(),
            access_policies_requests: None,
        })
    };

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
    use super::*;
    use crate::test_support::{ACCESS_TOKEN_ORG, access_token_login_mock, login, start_mock};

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

    fn secret_model(
        organization_id: &str,
        key: &str,
        value: &str,
        note: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "id": "15744a66-341a-4c62-af50-af960166b6bc",
            "organizationId": organization_id,
            "key": key,
            "value": value,
            "note": note,
            "creationDate": "2023-01-26T21:46:02.2182556Z",
            "revisionDate": "2023-01-26T21:46:02.2182557Z",
            "object": "secret"
        })
    }

    fn create_request(organization_id: uuid::Uuid) -> SecretCreateRequest {
        SecretCreateRequest {
            organization_id,
            key: "TEST".into(),
            value: "TEST".into(),
            note: "TEST".into(),
            project_ids: None,
        }
    }

    #[tokio::test]
    async fn access_token_create_uses_the_token_organization() {
        use wiremock::{Mock, ResponseTemplate, matchers};

        let (server, client) = start_mock(vec![access_token_login_mock()]).await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path(format!(
                "/api/organizations/{ACCESS_TOKEN_ORG}/secrets"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(secret_model(
                ACCESS_TOKEN_ORG,
                "2.pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==|Q6PkuT+KX/axrgN9ubD5Ajk2YNwxQkgs3WJM0S0wtG8=",
                "2.Gl34n9JYABC7V21qHcBzHg==|c1Ds244pob7i+8+MXe4++w==|Shimz/qKMYZmzSFWdeBzFb9dFz7oF6Uv9oqkws7rEe0=",
                "2.Cn9ABJy7+WfR4uUHwdYepg==|+nbJyU/6hSknoa5dcEJEUg==|1DTp/ZbwGO3L3RN+VMsCHz8XDr8egn/M5iSitGGysPA=",
            )))
            .expect(1)
            .mount(&server)
            .await;

        login(&client).await;

        let res = client
            .secrets()
            .create(&create_request(uuid::Uuid::new_v4()))
            .await
            .unwrap();
        assert_eq!(res.organization_id.to_string(), ACCESS_TOKEN_ORG);
        assert_eq!(res.value, "TEST");
    }

    #[tokio::test]
    async fn create_without_access_token_uses_the_request_organization() {
        use bitwarden_core::key_management::SymmetricKeySlotId;
        use wiremock::{Mock, ResponseTemplate, matchers};

        let (server, client) = start_mock(vec![]).await;
        let org = uuid::Uuid::new_v4();
        let slot = SymmetricKeySlotId::Organization(OrganizationId::new(org));
        let encrypted = {
            let mut ctx = client.client().internal.get_key_store().context_mut();
            let local = ctx.generate_symmetric_key();
            ctx.persist_symmetric_key(local, slot).unwrap();
            "TEST".encrypt(&mut ctx, slot).unwrap().to_string()
        };

        Mock::given(matchers::method("POST"))
            .and(matchers::path(format!("/api/organizations/{org}/secrets")))
            .respond_with(ResponseTemplate::new(200).set_body_json(secret_model(
                &org.to_string(),
                &encrypted,
                &encrypted,
                &encrypted,
            )))
            .expect(1)
            .mount(&server)
            .await;

        let res = client.secrets().create(&create_request(org)).await.unwrap();
        assert_eq!(res.organization_id, org);

        let other = uuid::Uuid::new_v4();
        let err = client
            .secrets()
            .create(&create_request(other))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MissingOrganizationKey(id) if id == OrganizationId::new(other)
        ));
    }
}
