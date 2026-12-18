use bitwarden_api_api::models::{
    ProjectServiceAccountsAccessPoliciesRequestModel, SecretAccessPoliciesRequestsModel,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    AccessPolicies, AccessPoliciesClient, AccessPolicyTargetType,
    MACHINE_ACCOUNT_ON_MACHINE_ACCOUNT, group_entry, machine_account_entry, map_entries,
    people_request, secret_policies, to_requests, user_entry,
};
use crate::error::SecretsManagerError;

/// Replaces the access policies on a target. Returns the policies as stored on the server.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessPoliciesPutRequest {
    pub target_type: AccessPolicyTargetType,
    pub target_id: Uuid,
    pub policies: AccessPolicies,
}

impl AccessPoliciesClient {
    /// Replaces the access policies on a project, machine account or secret and returns the
    /// policies as stored on the server.
    ///
    /// A project's grants are written with two requests (machine accounts, then people), so if
    /// the second fails the first may already have been saved.
    pub async fn put(
        &self,
        input: &AccessPoliciesPutRequest,
    ) -> Result<AccessPolicies, SecretsManagerError> {
        let id = input.target_id;
        let policies = &input.policies;

        let api = self.api_configurations.api_client.access_policies_api();

        // The result is built from the PUT responses rather than re-read: a caller who removed
        // their own grant can no longer read the target, so a follow-up GET would fail after the
        // writes landed.
        match input.target_type {
            AccessPolicyTargetType::Project => {
                // People last: a caller removing their own grant loses access to the project
                // once this succeeds, so any other failure must happen before it.
                let machine_accounts = api
                    .put_project_service_accounts_access_policies(
                        id,
                        Some(ProjectServiceAccountsAccessPoliciesRequestModel {
                            service_account_access_policy_requests: Some(to_requests(
                                &policies.machine_accounts,
                            )),
                        }),
                    )
                    .await?;
                let people = api
                    .put_project_people_access_policies(id, Some(people_request(policies)))
                    .await?;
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
                if !policies.machine_accounts.is_empty() {
                    return Err(SecretsManagerError::InvalidRequest(
                        MACHINE_ACCOUNT_ON_MACHINE_ACCOUNT.to_string(),
                    ));
                }
                let people = api
                    .put_service_account_people_access_policies(id, Some(people_request(policies)))
                    .await?;
                Ok(AccessPolicies {
                    users: map_entries(people.user_access_policies, user_entry)?,
                    groups: map_entries(people.group_access_policies, group_entry)?,
                    machine_accounts: Vec::new(),
                })
            }
            AccessPolicyTargetType::Secret => {
                let request = SecretAccessPoliciesRequestsModel {
                    user_access_policy_requests: Some(to_requests(&policies.users)),
                    group_access_policy_requests: Some(to_requests(&policies.groups)),
                    service_account_access_policy_requests: Some(to_requests(
                        &policies.machine_accounts,
                    )),
                };
                secret_policies(api.put_secret_access_policies(id, Some(request)).await?)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use uuid::Uuid;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path},
    };

    use super::*;
    use crate::{
        access_policies::{
            AccessPolicyEntry,
            AccessPolicyPermission::{self, Read, ReadWrite},
        },
        org_key::test_support::client_with_org_key,
    };

    fn entry(grantee_id: Uuid, permission: AccessPolicyPermission) -> AccessPolicyEntry {
        AccessPolicyEntry {
            grantee_id,
            permission,
        }
    }

    fn people_response(user: Uuid, group: Uuid) -> Value {
        json!({
            "userAccessPolicies": [{ "organizationUserId": user, "read": true, "write": false }],
            "groupAccessPolicies": [{ "groupId": group, "read": true, "write": true }],
        })
    }

    #[tokio::test]
    async fn project_put_maps_each_list_from_the_put_responses() {
        let server = MockServer::start().await;
        let project = Uuid::new_v4();
        let (user, group, machine_account) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let client = client_with_org_key(&server, Uuid::new_v4());

        let people_path = format!("/projects/{project}/access-policies/people");
        let sa_path = format!("/projects/{project}/access-policies/service-accounts");

        Mock::given(method("PUT"))
            .and(path(people_path.clone()))
            .and(body_json(json!({
                "userAccessPolicyRequests": [{ "granteeId": user, "read": true, "write": false }],
                "groupAccessPolicyRequests": [{ "granteeId": group, "read": true, "write": true }],
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(people_response(user, group)))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(sa_path.clone()))
            .and(body_json(json!({
                "serviceAccountAccessPolicyRequests": [
                    { "granteeId": machine_account, "read": true, "write": false }
                ],
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "serviceAccountAccessPolicies": [
                    { "serviceAccountId": machine_account, "read": true, "write": false }
                ],
            })))
            .expect(1)
            .mount(&server)
            .await;

        let res = client
            .access_policies()
            .put(&AccessPoliciesPutRequest {
                target_type: AccessPolicyTargetType::Project,
                target_id: project,
                policies: AccessPolicies {
                    users: vec![entry(user, Read)],
                    groups: vec![entry(group, ReadWrite)],
                    machine_accounts: vec![entry(machine_account, Read)],
                },
            })
            .await
            .unwrap();

        assert_eq!(
            res,
            AccessPolicies {
                users: vec![entry(user, Read)],
                groups: vec![entry(group, ReadWrite)],
                machine_accounts: vec![entry(machine_account, Read)],
            }
        );
    }

    #[tokio::test]
    async fn project_put_sends_empty_lists_to_clear_them() {
        let server = MockServer::start().await;
        let project = Uuid::new_v4();
        let machine_account = Uuid::new_v4();
        let client = client_with_org_key(&server, Uuid::new_v4());

        Mock::given(method("PUT"))
            .and(path(format!(
                "/projects/{project}/access-policies/service-accounts"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(format!("/projects/{project}/access-policies/people")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        client
            .access_policies()
            .put(&AccessPoliciesPutRequest {
                target_type: AccessPolicyTargetType::Project,
                target_id: project,
                policies: AccessPolicies {
                    machine_accounts: vec![entry(machine_account, ReadWrite)],
                    ..Default::default()
                },
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn project_put_updates_machine_accounts_before_people() {
        let server = MockServer::start().await;
        let project = Uuid::new_v4();
        let client = client_with_org_key(&server, Uuid::new_v4());

        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;

        client
            .access_policies()
            .put(&AccessPoliciesPutRequest {
                target_type: AccessPolicyTargetType::Project,
                target_id: project,
                policies: AccessPolicies::default(),
            })
            .await
            .unwrap();

        let puts: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "PUT")
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(
            puts,
            vec![
                format!("/projects/{project}/access-policies/service-accounts"),
                format!("/projects/{project}/access-policies/people"),
            ]
        );
    }

    #[tokio::test]
    async fn project_put_succeeds_when_the_caller_can_no_longer_read_the_project() {
        let server = MockServer::start().await;
        let project = Uuid::new_v4();
        let (user, group) = (Uuid::new_v4(), Uuid::new_v4());
        let client = client_with_org_key(&server, Uuid::new_v4());

        Mock::given(method("PUT"))
            .and(path(format!(
                "/projects/{project}/access-policies/service-accounts"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(format!("/projects/{project}/access-policies/people")))
            .respond_with(ResponseTemplate::new(200).set_body_json(people_response(user, group)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let res = client
            .access_policies()
            .put(&AccessPoliciesPutRequest {
                target_type: AccessPolicyTargetType::Project,
                target_id: project,
                policies: AccessPolicies {
                    users: vec![entry(user, Read)],
                    groups: vec![entry(group, ReadWrite)],
                    machine_accounts: Vec::new(),
                },
            })
            .await
            .unwrap();

        assert_eq!(res.users, vec![entry(user, Read)]);
        assert_eq!(res.groups, vec![entry(group, ReadWrite)]);
    }

    #[tokio::test]
    async fn machine_account_put_succeeds_when_the_caller_can_no_longer_read_it() {
        let server = MockServer::start().await;
        let machine_account = Uuid::new_v4();
        let (user, group) = (Uuid::new_v4(), Uuid::new_v4());
        let client = client_with_org_key(&server, Uuid::new_v4());

        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(200).set_body_json(people_response(user, group)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let res = client
            .access_policies()
            .put(&AccessPoliciesPutRequest {
                target_type: AccessPolicyTargetType::MachineAccount,
                target_id: machine_account,
                policies: AccessPolicies {
                    users: vec![entry(user, Read)],
                    groups: vec![entry(group, ReadWrite)],
                    machine_accounts: Vec::new(),
                },
            })
            .await
            .unwrap();

        assert_eq!(res.users, vec![entry(user, Read)]);
    }

    #[tokio::test]
    async fn machine_account_grantees_on_machine_account_are_rejected_before_any_request() {
        let server = MockServer::start().await;
        let client = client_with_org_key(&server, Uuid::new_v4());

        let err = client
            .access_policies()
            .put(&AccessPoliciesPutRequest {
                target_type: AccessPolicyTargetType::MachineAccount,
                target_id: Uuid::new_v4(),
                policies: AccessPolicies {
                    machine_accounts: vec![entry(Uuid::new_v4(), Read)],
                    ..Default::default()
                },
            })
            .await
            .unwrap_err();
        assert!(matches!(err, SecretsManagerError::InvalidRequest(_)));
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn response_with_write_but_no_read_is_rejected() {
        let server = MockServer::start().await;
        let client = client_with_org_key(&server, Uuid::new_v4());
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "userAccessPolicies": [
                    { "organizationUserId": Uuid::new_v4(), "read": false, "write": true }
                ],
            })))
            .mount(&server)
            .await;

        let err = client
            .access_policies()
            .put(&AccessPoliciesPutRequest {
                target_type: AccessPolicyTargetType::MachineAccount,
                target_id: Uuid::new_v4(),
                policies: AccessPolicies::default(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, SecretsManagerError::InvalidResponse(_)));
    }

    #[test]
    fn put_lists_are_required() {
        let missing = json!({ "users": [], "groups": [] });
        assert!(serde_json::from_value::<AccessPolicies>(missing).is_err());
    }

    #[tokio::test]
    async fn secret_put_uses_policy_endpoint_without_touching_the_secret() {
        let server = MockServer::start().await;
        let secret = Uuid::new_v4();
        let (user, machine_account) = (Uuid::new_v4(), Uuid::new_v4());
        let client = client_with_org_key(&server, Uuid::new_v4());

        Mock::given(method("PUT"))
            .and(path(format!("/secrets/{secret}/access-policies")))
            .and(body_json(json!({
                "userAccessPolicyRequests": [{ "granteeId": user, "read": true, "write": true }],
                "groupAccessPolicyRequests": [],
                "serviceAccountAccessPolicyRequests": [
                    { "granteeId": machine_account, "read": true, "write": false }
                ],
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "userAccessPolicies": [{ "organizationUserId": user, "read": true, "write": true }],
                "groupAccessPolicies": [],
                "serviceAccountAccessPolicies": [
                    { "serviceAccountId": machine_account, "read": true, "write": false }
                ],
            })))
            .expect(1)
            .mount(&server)
            .await;

        let res = client
            .access_policies()
            .put(&AccessPoliciesPutRequest {
                target_type: AccessPolicyTargetType::Secret,
                target_id: secret,
                policies: AccessPolicies {
                    users: vec![entry(user, ReadWrite)],
                    groups: vec![],
                    machine_accounts: vec![entry(machine_account, Read)],
                },
            })
            .await
            .unwrap();

        assert_eq!(
            res,
            AccessPolicies {
                users: vec![entry(user, ReadWrite)],
                groups: vec![],
                machine_accounts: vec![entry(machine_account, Read)],
            }
        );
        // Only the policy PUT: the secret itself is never read or written.
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn secret_put_sends_empty_lists_to_clear_them() {
        let server = MockServer::start().await;
        let secret = Uuid::new_v4();
        let client = client_with_org_key(&server, Uuid::new_v4());

        Mock::given(method("PUT"))
            .and(path(format!("/secrets/{secret}/access-policies")))
            .and(body_json(json!({
                "userAccessPolicyRequests": [],
                "groupAccessPolicyRequests": [],
                "serviceAccountAccessPolicyRequests": [],
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;

        let res = client
            .access_policies()
            .put(&AccessPoliciesPutRequest {
                target_type: AccessPolicyTargetType::Secret,
                target_id: secret,
                policies: AccessPolicies::default(),
            })
            .await
            .unwrap();
        assert_eq!(res, AccessPolicies::default());
    }
}
