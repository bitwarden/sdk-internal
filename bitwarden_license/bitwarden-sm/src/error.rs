use thiserror::Error;
use tracing::debug;
use validator::ValidationErrors;

#[derive(Debug, thiserror::Error)]
pub enum SecretsManagerError {
    #[error(transparent)]
    Validation(ValidationError),
    #[error(transparent)]
    Crypto(#[from] bitwarden_crypto::CryptoError),
    #[error(transparent)]
    Chrono(#[from] chrono::ParseError),

    #[error(transparent)]
    Api(#[from] bitwarden_core::ApiError),
    #[error(transparent)]
    MissingField(#[from] bitwarden_core::MissingFieldError),

    #[error("The key for organization {0} is not loaded")]
    MissingOrganizationKey(bitwarden_core::OrganizationId),
    #[error("Invalid request: {0}")]
    InvalidRequest(String),
    #[error("Invalid response: {0}")]
    InvalidResponse(String),
    #[cfg(feature = "member")]
    #[error("{0:?} {1} already has access to this target")]
    GrantExists(crate::access_policies::AccessPolicyGranteeType, uuid::Uuid),
    #[cfg(feature = "member")]
    #[error("{0:?} {1} has no access to this target")]
    GrantMissing(crate::access_policies::AccessPolicyGranteeType, uuid::Uuid),
    #[cfg(feature = "member")]
    #[error("The server did not apply the access policy change")]
    GrantNotApplied,
    #[cfg(feature = "member")]
    #[error(transparent)]
    AccessToken(#[from] bitwarden_access_token::AccessTokenError),
}

impl SecretsManagerError {
    /// Whether the server responded with 404 Not Found. Secrets Manager also returns 404 when the
    /// caller lacks access, so this doesn't prove the resource is gone.
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            SecretsManagerError::Api(bitwarden_core::ApiError::Response(content))
                if content.status.as_u16() == 404
        )
    }
}

// Validation
#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("{0} must not be empty")]
    Required(String),
    #[error("{0} must not exceed {1} characters in length")]
    ExceedsCharacterLength(String, u64),
    #[error("{0} must not contain only whitespaces")]
    OnlyWhitespaces(String),
    #[error("Unknown validation error: {0}")]
    Unknown(String),
}

const VALIDATION_LENGTH_CODE: &str = "length";
const VALIDATION_ONLY_WHITESPACES_CODE: &str = "only_whitespaces";

pub fn validate_only_whitespaces(value: &str) -> Result<(), validator::ValidationError> {
    if !value.is_empty() && value.trim().is_empty() {
        return Err(validator::ValidationError::new(
            VALIDATION_ONLY_WHITESPACES_CODE,
        ));
    }
    Ok(())
}

impl From<ValidationErrors> for ValidationError {
    fn from(e: ValidationErrors) -> Self {
        debug!(?e, "Validation errors");
        for (field_name, errors) in e.field_errors() {
            for error in errors {
                match error.code.as_ref() {
                    VALIDATION_LENGTH_CODE => {
                        if error.params.contains_key("min")
                            && error.params["min"].as_u64().expect("Min provided") == 1
                            && error.params["value"]
                                .as_str()
                                .expect("Value provided")
                                .is_empty()
                        {
                            return ValidationError::Required(field_name.to_string());
                        } else if error.params.contains_key("max") {
                            return ValidationError::ExceedsCharacterLength(
                                field_name.to_string(),
                                error.params["max"].as_u64().expect("Max provided"),
                            );
                        }
                    }
                    VALIDATION_ONLY_WHITESPACES_CODE => {
                        return ValidationError::OnlyWhitespaces(field_name.to_string());
                    }
                    _ => {}
                }
            }
        }
        ValidationError::Unknown(format!("{e:#?}"))
    }
}

impl From<ValidationErrors> for SecretsManagerError {
    fn from(e: ValidationErrors) -> Self {
        SecretsManagerError::Validation(e.into())
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::{
        ApiError, ClientSettings, OrganizationId, key_management::SymmetricKeySlotId,
    };
    use uuid::Uuid;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

    use super::*;
    use crate::{
        SecretsManagerClient,
        projects::{ProjectGetRequest, ProjectPutRequest},
        secrets::{SecretGetRequest, SecretPutRequest},
    };

    fn response_error(status: u16) -> ApiError {
        bitwarden_api_api::apis::ResponseContent {
            status: status.try_into().unwrap(),
            message: "body".to_string(),
        }
        .into()
    }

    #[test]
    fn api_404_is_not_found_with_the_same_message() {
        let expected = response_error(404).to_string();
        let err = SecretsManagerError::from(response_error(404));
        assert!(err.is_not_found());
        assert!(matches!(err, SecretsManagerError::Api(_)));
        assert_eq!(err.to_string(), expected);
    }

    #[test]
    fn other_api_errors_are_not_not_found() {
        let err = SecretsManagerError::from(response_error(500));
        assert!(!err.is_not_found());
        assert!(matches!(err, SecretsManagerError::Api(_)));
    }

    async fn not_found_client() -> (MockServer, SecretsManagerClient, Uuid) {
        let server = MockServer::start().await;
        Mock::given(matchers::any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let client = SecretsManagerClient::new(Some(ClientSettings {
            api_url: server.uri(),
            identity_url: server.uri(),
            ..Default::default()
        }));
        let org = Uuid::new_v4();
        {
            let mut ctx = client.client().internal.get_key_store().context_mut();
            let local = ctx.generate_symmetric_key();
            ctx.persist_symmetric_key(
                local,
                SymmetricKeySlotId::Organization(OrganizationId::new(org)),
            )
            .unwrap();
        }
        (server, client, org)
    }

    #[tokio::test]
    async fn project_get_and_put_return_not_found() {
        let (_server, client, org) = not_found_client().await;
        let id = Uuid::new_v4();

        let err = client
            .projects()
            .get(&ProjectGetRequest { id })
            .await
            .unwrap_err();
        assert!(err.is_not_found());
        assert!(err.to_string().contains("status code 404"));

        let err = client
            .projects()
            .update(&ProjectPutRequest {
                id,
                organization_id: org,
                name: "name".to_string(),
            })
            .await
            .unwrap_err();
        assert!(err.is_not_found());
    }

    #[tokio::test]
    async fn secret_get_and_put_return_not_found() {
        let (_server, client, org) = not_found_client().await;
        let id = Uuid::new_v4();

        let err = client
            .secrets()
            .get(&SecretGetRequest { id })
            .await
            .unwrap_err();
        assert!(err.is_not_found());

        let err = client
            .secrets()
            .update(&SecretPutRequest {
                id,
                organization_id: org,
                key: "key".to_string(),
                value: "value".to_string(),
                note: String::new(),
                project_ids: None,
                value_changed: true,
            })
            .await
            .unwrap_err();
        assert!(err.is_not_found());
    }
}
