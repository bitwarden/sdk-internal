use bitwarden_api_api::models::ServiceAccountCreateRequestModel;
use bitwarden_core::OrganizationId;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use super::{MachineAccountResponse, MachineAccountsClient, encrypt_name};
use crate::{
    error::{SecretsManagerError, validate_only_whitespaces},
    org_key::org_key,
};

/// Creates a machine account in an organization.
#[derive(Serialize, Deserialize, Debug, JsonSchema, Validate)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountCreateRequest {
    /// Organization that will own the machine account
    pub organization_id: Uuid,
    /// Plaintext name, encrypted with the organization key before it is sent
    #[validate(length(min = 1, max = 500), custom(function = validate_only_whitespaces))]
    pub name: String,
}

impl MachineAccountsClient {
    /// Creates a machine account in an organization. The name is trimmed and encrypted with the
    /// organization key before it is sent.
    pub async fn create(
        &self,
        input: &MachineAccountCreateRequest,
    ) -> Result<MachineAccountResponse, SecretsManagerError> {
        input.validate()?;
        let key = org_key(&self.key_store, OrganizationId::new(input.organization_id))?;
        let name = encrypt_name(&self.key_store, key, &input.name)?;

        let res = self
            .api_configurations
            .api_client
            .service_accounts_api()
            .create(
                input.organization_id,
                Some(ServiceAccountCreateRequestModel { name }),
            )
            .await?;

        MachineAccountResponse::process_response(res, &mut self.key_store.context())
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
    use crate::org_key::test_support::{client_with_org_key, decrypt, encrypt};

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
    async fn create_encrypts_and_decrypts_the_name() {
        let server = MockServer::start().await;
        let org = Uuid::new_v4();
        let id = Uuid::new_v4();
        let client = client_with_org_key(&server, org);

        Mock::given(method("POST"))
            .and(path(format!("/organizations/{org}/service-accounts")))
            .respond_with(ResponseTemplate::new(200).set_body_json(model(
                id,
                org,
                encrypt(&client, org, "ci"),
            )))
            .expect(1)
            .mount(&server)
            .await;

        let res = client
            .machine_accounts()
            .create(&MachineAccountCreateRequest {
                organization_id: org,
                name: "ci ".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(res.id, id);
        assert_eq!(res.name, "ci");

        let body: Value = server.received_requests().await.unwrap()[0]
            .body_json()
            .unwrap();
        assert_eq!(decrypt(&client, org, body["name"].as_str().unwrap()), "ci");
    }

    #[tokio::test]
    async fn create_rejects_empty_name() {
        let server = MockServer::start().await;
        let org = Uuid::new_v4();
        let client = client_with_org_key(&server, org);
        let err = client
            .machine_accounts()
            .create(&MachineAccountCreateRequest {
                organization_id: org,
                name: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "name must not be empty");
    }
}
