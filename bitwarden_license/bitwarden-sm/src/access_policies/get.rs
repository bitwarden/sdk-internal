use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    AccessPolicies, AccessPoliciesClient, AccessPolicyTargetType, endpoint::PolicyEndpoint,
};
use crate::error::SecretsManagerError;

/// Reads the access policies on a target.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessPoliciesGetRequest {
    pub target_type: AccessPolicyTargetType,
    pub target_id: Uuid,
}

impl AccessPoliciesClient {
    /// Reads the access policies on a project, machine account or secret.
    pub async fn get(
        &self,
        input: &AccessPoliciesGetRequest,
    ) -> Result<AccessPolicies, SecretsManagerError> {
        let id = input.target_id;

        match input.target_type {
            AccessPolicyTargetType::Project => {
                let people = PolicyEndpoint::ProjectPeople.read(self, id).await?;
                let machine_accounts = PolicyEndpoint::ProjectMachineAccounts
                    .read(self, id)
                    .await?;
                Ok(AccessPolicies {
                    machine_accounts: machine_accounts.machine_accounts,
                    ..people
                })
            }
            AccessPolicyTargetType::MachineAccount => {
                PolicyEndpoint::MachineAccountPeople.read(self, id).await
            }
            AccessPolicyTargetType::Secret => PolicyEndpoint::Secret.read(self, id).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{any, method},
    };

    use super::*;
    use crate::{error::SecretsManagerError, org_key::test_support::client_with_org_key};

    #[tokio::test]
    async fn get_returns_not_found() {
        let server = MockServer::start().await;
        let client = client_with_org_key(&server, Uuid::new_v4());
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        for target_type in [
            AccessPolicyTargetType::Project,
            AccessPolicyTargetType::MachineAccount,
            AccessPolicyTargetType::Secret,
        ] {
            let err = client
                .access_policies()
                .get(&AccessPoliciesGetRequest {
                    target_type,
                    target_id: Uuid::new_v4(),
                })
                .await
                .unwrap_err();
            assert!(err.is_not_found(), "get {target_type:?}");
        }
    }

    #[tokio::test]
    async fn response_with_write_but_no_read_is_rejected() {
        let server = MockServer::start().await;
        let client = client_with_org_key(&server, Uuid::new_v4());
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "userAccessPolicies": [
                    { "organizationUserId": Uuid::new_v4(), "read": false, "write": true }
                ],
            })))
            .mount(&server)
            .await;

        let err = client
            .access_policies()
            .get(&AccessPoliciesGetRequest {
                target_type: AccessPolicyTargetType::MachineAccount,
                target_id: Uuid::new_v4(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, SecretsManagerError::InvalidResponse(_)));
    }
}
