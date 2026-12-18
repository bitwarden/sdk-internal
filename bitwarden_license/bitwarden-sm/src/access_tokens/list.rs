use bitwarden_api_api::models::AccessTokenResponseModel;
use bitwarden_core::{OrganizationId, require};
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{AccessTokensClient, decrypt_name, parse_optional_date};
use crate::{error::SecretsManagerError, org_key::org_key};

/// Lists a machine account's access tokens.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokensListRequest {
    /// Organization that owns the machine account, needed to decrypt token names
    pub organization_id: Uuid,
    pub machine_account_id: Uuid,
}

/// A list of access tokens.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokensResponse {
    pub data: Vec<AccessTokenResponse>,
}

/// Access token metadata. The token value itself is never returned.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokenResponse {
    pub id: Uuid,
    pub name: String,
    pub scopes: Vec<String>,
    pub expire_at: Option<DateTime<Utc>>,
    pub creation_date: DateTime<Utc>,
    pub revision_date: DateTime<Utc>,
}

impl AccessTokensClient {
    /// Lists a machine account's access tokens with their names decrypted. The token values are
    /// never returned.
    pub async fn list(
        &self,
        input: &AccessTokensListRequest,
    ) -> Result<AccessTokensResponse, SecretsManagerError> {
        let key = org_key(&self.key_store, OrganizationId::new(input.organization_id))?;

        let res = self
            .api_configurations
            .api_client
            .service_accounts_api()
            .get_access_tokens(input.machine_account_id)
            .await?;

        Ok(AccessTokensResponse {
            data: res
                .data
                .unwrap_or_default()
                .into_iter()
                .map(|r: AccessTokenResponseModel| {
                    Ok(AccessTokenResponse {
                        id: require!(r.id),
                        name: decrypt_name(&self.key_store, key, r.name)?,
                        scopes: r.scopes.unwrap_or_default(),
                        expire_at: parse_optional_date(r.expire_at)?,
                        creation_date: require!(r.creation_date).parse()?,
                        revision_date: require!(r.revision_date).parse()?,
                    })
                })
                .collect::<Result<_, SecretsManagerError>>()?,
        })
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
    use crate::org_key::test_support::{client_with_org_key, encrypt};

    #[tokio::test]
    async fn list_decrypts_names() {
        let server = MockServer::start().await;
        let org = Uuid::new_v4();
        let machine_account = Uuid::new_v4();
        let client = client_with_org_key(&server, org);

        Mock::given(method("GET"))
            .and(path(format!(
                "/service-accounts/{machine_account}/access-tokens"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{
                    "id": Uuid::new_v4(),
                    "name": encrypt(&client, org, "deploy"),
                    "scopes": ["api.secrets"],
                    "expireAt": "2027-01-01T00:00:00Z",
                    "creationDate": "2026-12-09T10:00:00Z",
                    "revisionDate": "2026-12-09T10:00:00Z",
                }]
            })))
            .mount(&server)
            .await;

        let res = client
            .access_tokens()
            .list(&AccessTokensListRequest {
                organization_id: org,
                machine_account_id: machine_account,
            })
            .await
            .unwrap();

        assert_eq!(res.data.len(), 1);
        assert_eq!(res.data[0].name, "deploy");
        assert_eq!(res.data[0].scopes, vec!["api.secrets".to_string()]);
        assert!(res.data[0].expire_at.is_some());
    }
}
