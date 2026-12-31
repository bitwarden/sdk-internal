use bitwarden_api_api::models::RevokeAccessTokensRequest;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::AccessTokensClient;
use crate::error::SecretsManagerError;

/// Revokes access tokens of a machine account.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokensRevokeRequest {
    pub machine_account_id: Uuid,
    /// IDs of the access tokens to revoke
    pub ids: Vec<Uuid>,
}

/// Empty response from a revoke.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokensRevokeResponse {}

impl AccessTokensClient {
    /// Revokes the given access tokens of a machine account.
    pub async fn revoke(
        &self,
        input: &AccessTokensRevokeRequest,
    ) -> Result<AccessTokensRevokeResponse, SecretsManagerError> {
        self.api_configurations
            .api_client
            .service_accounts_api()
            .revoke_access_tokens(
                input.machine_account_id,
                Some(RevokeAccessTokensRequest {
                    ids: input.ids.clone(),
                }),
            )
            .await?;

        Ok(AccessTokensRevokeResponse {})
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use uuid::Uuid;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use super::*;
    use crate::org_key::test_support::client_with_org_key;

    #[tokio::test]
    async fn revoke_posts_ids() {
        let server = MockServer::start().await;
        let machine_account = Uuid::new_v4();
        let id = Uuid::new_v4();
        let client = client_with_org_key(&server, Uuid::new_v4());

        Mock::given(method("POST"))
            .and(path(format!(
                "/service-accounts/{machine_account}/access-tokens/revoke"
            )))
            .and(wiremock::matchers::body_json(json!({ "ids": [id] })))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        client
            .access_tokens()
            .revoke(&AccessTokensRevokeRequest {
                machine_account_id: machine_account,
                ids: vec![id],
            })
            .await
            .unwrap();
    }
}
