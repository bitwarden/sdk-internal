use bitwarden_api_api::models::{
    ProjectServiceAccountsAccessPoliciesRequestModel, SecretAccessPoliciesRequestsModel,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    AccessPolicies, AccessPoliciesClient, AccessPolicyEntry, AccessPolicyPermission,
    AccessPolicyTargetType, MACHINE_ACCOUNT_ON_MACHINE_ACCOUNT, group_entry, machine_account_entry,
    map_entries, people_request, secret_policies, to_requests, user_entry,
};
use crate::error::SecretsManagerError;

/// Which list a grant is in. Wire names are prefixed for the same reason as
/// [AccessPolicyTargetType].
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema, Clone, Copy, PartialEq, Eq)]
pub enum AccessPolicyGranteeType {
    #[serde(rename = "granteeUser")]
    User,
    #[serde(rename = "granteeGroup")]
    Group,
    #[serde(rename = "granteeMachineAccount")]
    MachineAccount,
}

/// One grant on one target. `grantee_id` is an organization user ID, group ID or machine account
/// ID, depending on `grantee_type`.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessPolicyGrant {
    pub target_type: AccessPolicyTargetType,
    pub target_id: Uuid,
    pub grantee_type: AccessPolicyGranteeType,
    pub grantee_id: Uuid,
    pub permission: AccessPolicyPermission,
}

/// Identifies one grant to remove.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessPolicyGrantRemoveRequest {
    pub target_type: AccessPolicyTargetType,
    pub target_id: Uuid,
    pub grantee_type: AccessPolicyGranteeType,
    pub grantee_id: Uuid,
}

/// Empty response from a remove.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessPolicyGrantRemoveResponse {}

fn list(policies: &AccessPolicies, grantee_type: AccessPolicyGranteeType) -> &[AccessPolicyEntry] {
    match grantee_type {
        AccessPolicyGranteeType::User => &policies.users,
        AccessPolicyGranteeType::Group => &policies.groups,
        AccessPolicyGranteeType::MachineAccount => &policies.machine_accounts,
    }
}

fn list_mut(
    policies: &mut AccessPolicies,
    grantee_type: AccessPolicyGranteeType,
) -> &mut Vec<AccessPolicyEntry> {
    match grantee_type {
        AccessPolicyGranteeType::User => &mut policies.users,
        AccessPolicyGranteeType::Group => &mut policies.groups,
        AccessPolicyGranteeType::MachineAccount => &mut policies.machine_accounts,
    }
}

fn find(
    policies: &AccessPolicies,
    grantee_type: AccessPolicyGranteeType,
    grantee_id: Uuid,
) -> Option<AccessPolicyPermission> {
    list(policies, grantee_type)
        .iter()
        .find(|e| e.grantee_id == grantee_id)
        .map(|e| e.permission)
}

impl AccessPoliciesClient {
    /// Changes one grant with a single read and at most one write.
    ///
    /// `decide` receives the grantee's current permission (`None` if it has no grant) and returns
    /// the desired one (`None` for no grant), or an error, in which case nothing is written. If
    /// the desired state is already the current one, nothing is written either.
    ///
    /// The server only replaces whole lists, so this reads the endpoint that holds the grantee
    /// type, changes the one entry and writes that endpoint back. The result is taken from the
    /// write response rather than a follow-up read: a caller who removed their own grant can no
    /// longer read the target.
    pub(super) async fn modify_grant(
        &self,
        target_type: AccessPolicyTargetType,
        target_id: Uuid,
        grantee_type: AccessPolicyGranteeType,
        grantee_id: Uuid,
        decide: impl FnOnce(
            Option<AccessPolicyPermission>,
        ) -> Result<Option<AccessPolicyPermission>, SecretsManagerError>,
    ) -> Result<Option<AccessPolicyPermission>, SecretsManagerError> {
        use AccessPolicyTargetType as Target;

        if target_type == Target::MachineAccount
            && grantee_type == AccessPolicyGranteeType::MachineAccount
        {
            return Err(SecretsManagerError::InvalidRequest(
                MACHINE_ACCOUNT_ON_MACHINE_ACCOUNT.to_string(),
            ));
        }

        let api = self.api_configurations.api_client.access_policies_api();
        let id = target_id;
        // Users and groups share the people endpoints; machine accounts have their own on
        // projects.
        let people = grantee_type != AccessPolicyGranteeType::MachineAccount;

        let current = match (target_type, people) {
            (Target::Project, true) => {
                let p = api.get_project_people_access_policies(id).await?;
                AccessPolicies {
                    users: map_entries(p.user_access_policies, user_entry)?,
                    groups: map_entries(p.group_access_policies, group_entry)?,
                    machine_accounts: Vec::new(),
                }
            }
            (Target::Project, false) => {
                let p = api.get_project_service_accounts_access_policies(id).await?;
                AccessPolicies {
                    machine_accounts: map_entries(
                        p.service_account_access_policies,
                        machine_account_entry,
                    )?,
                    ..Default::default()
                }
            }
            (Target::MachineAccount, _) => {
                let p = api.get_service_account_people_access_policies(id).await?;
                AccessPolicies {
                    users: map_entries(p.user_access_policies, user_entry)?,
                    groups: map_entries(p.group_access_policies, group_entry)?,
                    machine_accounts: Vec::new(),
                }
            }
            (Target::Secret, _) => secret_policies(api.get_secret_access_policies(id).await?)?,
        };

        let existing = find(&current, grantee_type, grantee_id);
        let desired = decide(existing)?;
        if desired == existing {
            return Ok(existing);
        }

        let mut modified = current;
        let entries = list_mut(&mut modified, grantee_type);
        let position = entries.iter().position(|e| e.grantee_id == grantee_id);
        match (position, desired) {
            (Some(i), Some(permission)) => entries[i].permission = permission,
            (None, Some(permission)) => entries.push(AccessPolicyEntry {
                grantee_id,
                permission,
            }),
            (Some(i), None) => {
                entries.remove(i);
            }
            (None, None) => {}
        }

        let stored = match (target_type, people) {
            (Target::Project, true) => {
                let p = api
                    .put_project_people_access_policies(id, Some(people_request(&modified)))
                    .await?;
                AccessPolicies {
                    users: map_entries(p.user_access_policies, user_entry)?,
                    groups: map_entries(p.group_access_policies, group_entry)?,
                    machine_accounts: Vec::new(),
                }
            }
            (Target::Project, false) => {
                let p = api
                    .put_project_service_accounts_access_policies(
                        id,
                        Some(ProjectServiceAccountsAccessPoliciesRequestModel {
                            service_account_access_policy_requests: Some(to_requests(
                                &modified.machine_accounts,
                            )),
                        }),
                    )
                    .await?;
                AccessPolicies {
                    machine_accounts: map_entries(
                        p.service_account_access_policies,
                        machine_account_entry,
                    )?,
                    ..Default::default()
                }
            }
            (Target::MachineAccount, _) => {
                let p = api
                    .put_service_account_people_access_policies(id, Some(people_request(&modified)))
                    .await?;
                AccessPolicies {
                    users: map_entries(p.user_access_policies, user_entry)?,
                    groups: map_entries(p.group_access_policies, group_entry)?,
                    machine_accounts: Vec::new(),
                }
            }
            (Target::Secret, _) => secret_policies(
                api.put_secret_access_policies(
                    id,
                    Some(SecretAccessPoliciesRequestsModel {
                        user_access_policy_requests: Some(to_requests(&modified.users)),
                        group_access_policy_requests: Some(to_requests(&modified.groups)),
                        service_account_access_policy_requests: Some(to_requests(
                            &modified.machine_accounts,
                        )),
                    }),
                )
                .await?,
            )?,
        };

        let stored_permission = find(&stored, grantee_type, grantee_id);
        if stored_permission != desired {
            return Err(SecretsManagerError::GrantNotApplied);
        }
        Ok(stored_permission)
    }
}

#[cfg(test)]
pub(super) mod test_support {
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{any, body_json, method, path},
    };

    use super::*;
    use crate::{SecretsManagerClient, org_key::test_support::client_with_org_key};

    /// Every target and grantee combination the server can hold.
    pub(in crate::access_policies) const COMBOS: [(
        AccessPolicyTargetType,
        AccessPolicyGranteeType,
    ); 8] = [
        (
            AccessPolicyTargetType::Project,
            AccessPolicyGranteeType::User,
        ),
        (
            AccessPolicyTargetType::Project,
            AccessPolicyGranteeType::Group,
        ),
        (
            AccessPolicyTargetType::Project,
            AccessPolicyGranteeType::MachineAccount,
        ),
        (
            AccessPolicyTargetType::MachineAccount,
            AccessPolicyGranteeType::User,
        ),
        (
            AccessPolicyTargetType::MachineAccount,
            AccessPolicyGranteeType::Group,
        ),
        (
            AccessPolicyTargetType::Secret,
            AccessPolicyGranteeType::User,
        ),
        (
            AccessPolicyTargetType::Secret,
            AccessPolicyGranteeType::Group,
        ),
        (
            AccessPolicyTargetType::Secret,
            AccessPolicyGranteeType::MachineAccount,
        ),
    ];

    #[derive(Clone, Copy, PartialEq)]
    enum Endpoint {
        People,
        MachineAccounts,
        Secret,
    }

    fn flags(permission: AccessPolicyPermission) -> (bool, bool) {
        (true, permission.write())
    }

    /// A target with one existing grant of each kind, and the mock server standing in for it.
    pub(in crate::access_policies) struct Scenario {
        pub server: MockServer,
        pub client: SecretsManagerClient,
        pub target_type: AccessPolicyTargetType,
        pub target_id: Uuid,
        pub grantee_type: AccessPolicyGranteeType,
        pub grantee_id: Uuid,
        /// The grants on the target before the operation
        pub current: AccessPolicies,
        endpoint: Endpoint,
    }

    impl Scenario {
        pub async fn new(
            target_type: AccessPolicyTargetType,
            grantee_type: AccessPolicyGranteeType,
        ) -> Self {
            let server = MockServer::start().await;
            let client = client_with_org_key(&server, Uuid::new_v4());
            let entry = |permission| AccessPolicyEntry {
                grantee_id: Uuid::new_v4(),
                permission,
            };
            let endpoint = match (target_type, grantee_type) {
                (AccessPolicyTargetType::Secret, _) => Endpoint::Secret,
                (AccessPolicyTargetType::Project, AccessPolicyGranteeType::MachineAccount) => {
                    Endpoint::MachineAccounts
                }
                _ => Endpoint::People,
            };
            Self {
                server,
                client,
                target_type,
                target_id: Uuid::new_v4(),
                grantee_type,
                grantee_id: Uuid::new_v4(),
                current: AccessPolicies {
                    users: vec![entry(AccessPolicyPermission::Read)],
                    groups: vec![entry(AccessPolicyPermission::ReadWrite)],
                    machine_accounts: vec![entry(AccessPolicyPermission::Read)],
                },
                endpoint,
            }
        }

        pub fn grant(&self, permission: AccessPolicyPermission) -> AccessPolicyGrant {
            AccessPolicyGrant {
                target_type: self.target_type,
                target_id: self.target_id,
                grantee_type: self.grantee_type,
                grantee_id: self.grantee_id,
                permission,
            }
        }

        /// Puts the grantee in `current` with `permission`.
        pub fn with_grant(mut self, permission: AccessPolicyPermission) -> Self {
            list_mut(&mut self.current, self.grantee_type).push(AccessPolicyEntry {
                grantee_id: self.grantee_id,
                permission,
            });
            self
        }

        /// `current` with the grantee set to `permission`, or removed for `None`.
        pub fn after(&self, permission: Option<AccessPolicyPermission>) -> AccessPolicies {
            let mut policies = self.current.clone();
            let entries = list_mut(&mut policies, self.grantee_type);
            entries.retain(|e| e.grantee_id != self.grantee_id);
            if let Some(permission) = permission {
                entries.push(AccessPolicyEntry {
                    grantee_id: self.grantee_id,
                    permission,
                });
            }
            policies
        }

        fn path(&self) -> String {
            let id = self.target_id;
            match (self.target_type, self.endpoint) {
                (AccessPolicyTargetType::Project, Endpoint::MachineAccounts) => {
                    format!("/projects/{id}/access-policies/service-accounts")
                }
                (AccessPolicyTargetType::Project, _) => {
                    format!("/projects/{id}/access-policies/people")
                }
                (AccessPolicyTargetType::MachineAccount, _) => {
                    format!("/service-accounts/{id}/access-policies/people")
                }
                (AccessPolicyTargetType::Secret, _) => format!("/secrets/{id}/access-policies"),
            }
        }

        fn entries_json(entries: &[AccessPolicyEntry], id_key: &str) -> Vec<Value> {
            entries
                .iter()
                .map(|e| {
                    let (read, write) = flags(e.permission);
                    json!({ id_key: e.grantee_id, "read": read, "write": write })
                })
                .collect()
        }

        fn response_json(&self, p: &AccessPolicies) -> Value {
            let users = Self::entries_json(&p.users, "organizationUserId");
            let groups = Self::entries_json(&p.groups, "groupId");
            let machine_accounts = Self::entries_json(&p.machine_accounts, "serviceAccountId");
            match self.endpoint {
                Endpoint::People => {
                    json!({ "userAccessPolicies": users, "groupAccessPolicies": groups })
                }
                Endpoint::MachineAccounts => {
                    json!({ "serviceAccountAccessPolicies": machine_accounts })
                }
                Endpoint::Secret => json!({
                    "userAccessPolicies": users,
                    "groupAccessPolicies": groups,
                    "serviceAccountAccessPolicies": machine_accounts,
                }),
            }
        }

        fn request_json(&self, p: &AccessPolicies) -> Value {
            let requests = |entries: &[AccessPolicyEntry]| -> Vec<Value> {
                entries
                    .iter()
                    .map(|e| {
                        let (read, write) = flags(e.permission);
                        json!({ "granteeId": e.grantee_id, "read": read, "write": write })
                    })
                    .collect()
            };
            match self.endpoint {
                Endpoint::People => json!({
                    "userAccessPolicyRequests": requests(&p.users),
                    "groupAccessPolicyRequests": requests(&p.groups),
                }),
                Endpoint::MachineAccounts => {
                    json!({ "serviceAccountAccessPolicyRequests": requests(&p.machine_accounts) })
                }
                Endpoint::Secret => json!({
                    "userAccessPolicyRequests": requests(&p.users),
                    "groupAccessPolicyRequests": requests(&p.groups),
                    "serviceAccountAccessPolicyRequests": requests(&p.machine_accounts),
                }),
            }
        }

        /// Expects exactly one GET of the grantee's endpoint, answering with `current`.
        pub async fn mount_get(&self) {
            Mock::given(method("GET"))
                .and(path(self.path()))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(self.response_json(&self.current)),
                )
                .expect(1)
                .mount(&self.server)
                .await;
        }

        /// Expects exactly one PUT of the grantee's endpoint with `sent`, answering with `stored`.
        pub async fn mount_put(&self, sent: &AccessPolicies, stored: &AccessPolicies) {
            Mock::given(method("PUT"))
                .and(path(self.path()))
                .and(body_json(self.request_json(sent)))
                .respond_with(ResponseTemplate::new(200).set_body_json(self.response_json(stored)))
                .expect(1)
                .mount(&self.server)
                .await;
        }

        /// Fails the test if any request reaches the server other than those mounted before.
        pub async fn forbid_other_requests(&self) {
            Mock::given(any())
                .respond_with(ResponseTemplate::new(500))
                .expect(0)
                .mount(&self.server)
                .await;
        }
    }
}
