use bitwarden_api_api::models::ServiceAccountUpdateRequestModel;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use super::{MachineAccountResponse, MachineAccountsClient, encrypt_name, machine_account_org_key};
use crate::error::{SecretsManagerError, validate_only_whitespaces};

/// Renames a machine account.
#[derive(Serialize, Deserialize, Debug, JsonSchema, Validate)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountPutRequest {
    /// ID of the machine account
    pub id: Uuid,
    /// Organization that owns the machine account. Its key encrypts the new name, and the update
    /// is rejected if the machine account belongs to a different organization.
    pub organization_id: Uuid,
    /// New plaintext name
    #[validate(length(min = 1, max = 500), custom(function = validate_only_whitespaces))]
    pub name: String,
}

impl MachineAccountsClient {
    /// Renames a machine account. The name is trimmed and encrypted with the organization key,
    /// after checking that the machine account belongs to the given organization.
    pub async fn update(
        &self,
        input: &MachineAccountPutRequest,
    ) -> Result<MachineAccountResponse, SecretsManagerError> {
        input.validate()?;
        let key = machine_account_org_key(
            &self.api_configurations,
            &self.key_store,
            input.id,
            input.organization_id,
        )
        .await?;
        let name = encrypt_name(&self.key_store, key, &input.name)?;

        let res = self
            .api_configurations
            .api_client
            .service_accounts_api()
            .update(input.id, Some(ServiceAccountUpdateRequestModel { name }))
            .await?;

        MachineAccountResponse::process_response(res, &mut self.key_store.context())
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
    async fn update_rejects_an_organization_the_machine_account_is_not_in() {
        let server = MockServer::start().await;
        let org = Uuid::new_v4();
        let machine_account = Uuid::new_v4();
        let client = client_with_org_key(&server, org);

        Mock::given(method("GET"))
            .and(path(format!("/service-accounts/{machine_account}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": machine_account,
                "organizationId": Uuid::new_v4(),
            })))
            .mount(&server)
            .await;

        let err = client
            .machine_accounts()
            .update(&MachineAccountPutRequest {
                id: machine_account,
                organization_id: org,
                name: "ci".to_string(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, SecretsManagerError::InvalidRequest(_)));
        let requests = server.received_requests().await.unwrap();
        assert!(requests.iter().all(|r| r.method.as_str() == "GET"));
    }
}
