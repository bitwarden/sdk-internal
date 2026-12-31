use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{MachineAccountResponse, MachineAccountsClient};
use crate::error::SecretsManagerError;

/// Fetches one machine account.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountGetRequest {
    /// ID of the machine account
    pub id: Uuid,
}

impl MachineAccountsClient {
    /// Fetches one machine account and decrypts its name.
    pub async fn get(
        &self,
        input: &MachineAccountGetRequest,
    ) -> Result<MachineAccountResponse, SecretsManagerError> {
        let res = self
            .api_configurations
            .api_client
            .service_accounts_api()
            .get_by_service_account_id(input.id)
            .await?;

        MachineAccountResponse::process_response(res, &mut self.key_store.context())
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::{
        machine_accounts::MachineAccountPutRequest, org_key::test_support::client_with_org_key,
    };

    #[tokio::test]
    async fn get_and_update_return_not_found() {
        let server = MockServer::start().await;
        let org = Uuid::new_v4();
        let id = Uuid::new_v4();
        let client = client_with_org_key(&server, org);
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let err = client
            .machine_accounts()
            .get(&MachineAccountGetRequest { id })
            .await
            .unwrap_err();
        assert!(err.is_not_found());

        let err = client
            .machine_accounts()
            .update(&MachineAccountPutRequest {
                id,
                organization_id: org,
                name: "ci".to_string(),
            })
            .await
            .unwrap_err();
        assert!(err.is_not_found());
    }
}
