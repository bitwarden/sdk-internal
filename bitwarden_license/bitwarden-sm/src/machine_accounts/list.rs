use bitwarden_api_api::models::ServiceAccountSecretsDetailsResponseModel;
use bitwarden_core::key_management::KeySlotIds;
use bitwarden_crypto::KeyStoreContext;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{MachineAccountResponse, MachineAccountsClient};
use crate::error::SecretsManagerError;

/// Lists the machine accounts the caller can see in an organization.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountsListRequest {
    /// Organization to list machine accounts for
    pub organization_id: Uuid,
}

/// A list of machine accounts.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountsResponse {
    pub data: Vec<MachineAccountResponse>,
}

impl MachineAccountResponse {
    fn process_details(
        r: ServiceAccountSecretsDetailsResponseModel,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> Result<Self, SecretsManagerError> {
        Self::from_parts(
            r.id,
            r.organization_id,
            r.name,
            r.creation_date,
            r.revision_date,
            ctx,
        )
    }
}

impl MachineAccountsClient {
    /// Lists the machine accounts the caller can see in an organization, with names decrypted.
    pub async fn list(
        &self,
        input: &MachineAccountsListRequest,
    ) -> Result<MachineAccountsResponse, SecretsManagerError> {
        let res = self
            .api_configurations
            .api_client
            .service_accounts_api()
            .list_by_organization(input.organization_id, None)
            .await?;

        let mut ctx = self.key_store.context();
        Ok(MachineAccountsResponse {
            data: res
                .data
                .unwrap_or_default()
                .into_iter()
                .map(|r| MachineAccountResponse::process_details(r, &mut ctx))
                .collect::<Result<_, _>>()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use uuid::Uuid;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use super::*;
    use crate::org_key::test_support::{client_with_org_key, encrypt};

    fn model(id: Uuid, org: Uuid, name: String) -> Value {
        json!({
            "id": id,
            "organizationId": org,
            "name": name,
            "creationDate": "2026-12-09T10:00:00Z",
            "revisionDate": "2026-12-09T10:00:00Z",
        })
    }

    #[tokio::test]
    async fn list_decrypts_every_name() {
        let server = MockServer::start().await;
        let org = Uuid::new_v4();
        let client = client_with_org_key(&server, org);

        Mock::given(method("GET"))
            .and(path(format!("/organizations/{org}/service-accounts")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [
                    model(Uuid::new_v4(), org, encrypt(&client, org, "a")),
                    model(Uuid::new_v4(), org, encrypt(&client, org, "b")),
                ]
            })))
            .mount(&server)
            .await;

        let res = client
            .machine_accounts()
            .list(&MachineAccountsListRequest {
                organization_id: org,
            })
            .await
            .unwrap();
        let names: Vec<_> = res.data.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
    }
}
