use bitwarden_api_api::models::BulkDeleteResponseModel;
use bitwarden_core::require;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::MachineAccountsClient;
use crate::error::SecretsManagerError;

/// Deletes machine accounts.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountsDeleteRequest {
    /// IDs of the machine accounts to delete
    pub ids: Vec<Uuid>,
}

/// Per-ID outcome of a bulk delete.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountsDeleteResponse {
    pub data: Vec<MachineAccountDeleteResponse>,
}

/// Outcome of deleting one machine account. `error` is set when the server refused it.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountDeleteResponse {
    pub id: Uuid,
    pub error: Option<String>,
}

impl MachineAccountsClient {
    /// Deletes machine accounts. The result reports, per ID, whether the server refused it.
    pub async fn delete(
        &self,
        input: MachineAccountsDeleteRequest,
    ) -> Result<MachineAccountsDeleteResponse, SecretsManagerError> {
        let res = self
            .api_configurations
            .api_client
            .service_accounts_api()
            .bulk_delete(Some(input.ids))
            .await?;

        Ok(MachineAccountsDeleteResponse {
            data: res
                .data
                .unwrap_or_default()
                .into_iter()
                .map(|r: BulkDeleteResponseModel| {
                    Ok(MachineAccountDeleteResponse {
                        id: require!(r.id),
                        error: r.error,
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
    use crate::org_key::test_support::client_with_org_key;

    #[tokio::test]
    async fn delete_maps_per_id_errors() {
        let server = MockServer::start().await;
        let client = client_with_org_key(&server, Uuid::new_v4());
        let (ok, denied) = (Uuid::new_v4(), Uuid::new_v4());

        Mock::given(method("POST"))
            .and(path("/service-accounts/delete"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [
                    { "id": ok, "error": null },
                    { "id": denied, "error": "access denied" },
                ]
            })))
            .mount(&server)
            .await;

        let res = client
            .machine_accounts()
            .delete(MachineAccountsDeleteRequest {
                ids: vec![ok, denied],
            })
            .await
            .unwrap();
        assert_eq!(res.data[0].error, None);
        assert_eq!(res.data[1].error.as_deref(), Some("access denied"));
    }
}
