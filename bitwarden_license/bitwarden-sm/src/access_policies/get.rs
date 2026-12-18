use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    AccessPolicies, AccessPoliciesClient, AccessPolicyTargetType, group_entry,
    machine_account_entry, map_entries, secret_policies, user_entry,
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
        let api = self.api_configurations.api_client.access_policies_api();
        let id = input.target_id;

        match input.target_type {
            AccessPolicyTargetType::Project => {
                let people = api.get_project_people_access_policies(id).await?;
                let machine_accounts = api.get_project_service_accounts_access_policies(id).await?;
                Ok(AccessPolicies {
                    users: map_entries(people.user_access_policies, user_entry)?,
                    groups: map_entries(people.group_access_policies, group_entry)?,
                    machine_accounts: map_entries(
                        machine_accounts.service_account_access_policies,
                        machine_account_entry,
                    )?,
                })
            }
            AccessPolicyTargetType::MachineAccount => {
                let people = api.get_service_account_people_access_policies(id).await?;
                Ok(AccessPolicies {
                    users: map_entries(people.user_access_policies, user_entry)?,
                    groups: map_entries(people.group_access_policies, group_entry)?,
                    machine_accounts: Vec::new(),
                })
            }
            AccessPolicyTargetType::Secret => {
                secret_policies(api.get_secret_access_policies(id).await?)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::{
        access_policies::AccessPoliciesPutRequest, org_key::test_support::client_with_org_key,
    };

    #[tokio::test]
    async fn get_and_put_return_not_found() {
        let server = MockServer::start().await;
        let client = client_with_org_key(&server, Uuid::new_v4());
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        for target_type in [
            AccessPolicyTargetType::Project,
            AccessPolicyTargetType::MachineAccount,
            AccessPolicyTargetType::Secret,
        ] {
            let target_id = Uuid::new_v4();
            let err = client
                .access_policies()
                .get(&AccessPoliciesGetRequest {
                    target_type,
                    target_id,
                })
                .await
                .unwrap_err();
            assert!(err.is_not_found(), "get {target_type:?}");

            let err = client
                .access_policies()
                .put(&AccessPoliciesPutRequest {
                    target_type,
                    target_id,
                    policies: AccessPolicies::default(),
                })
                .await
                .unwrap_err();
            assert!(err.is_not_found(), "put {target_type:?}");
        }
    }
}
