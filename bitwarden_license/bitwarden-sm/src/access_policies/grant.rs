use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    AccessPolicies, AccessPoliciesClient, AccessPolicyEntry, AccessPolicyPermission,
    AccessPolicyTargetType, endpoint::PolicyEndpoint,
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
        let endpoint = PolicyEndpoint::for_grantee(target_type, grantee_type)?;

        let current = endpoint.read(self, target_id).await?;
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

        let stored = endpoint.write(self, target_id, &modified).await?;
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

    /// A target holding one grant of each kind, and the mock server standing in for it.
    pub(in crate::access_policies) struct Scenario {
        pub server: MockServer,
        pub client: SecretsManagerClient,
        pub target_type: AccessPolicyTargetType,
        pub target_id: Uuid,
        pub grantee_type: AccessPolicyGranteeType,
        pub grantee_id: Uuid,
        /// The grants on the target before the operation
        pub current: AccessPolicies,
        endpoint: PolicyEndpoint,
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
                endpoint: PolicyEndpoint::for_grantee(target_type, grantee_type).unwrap(),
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

        pub fn path(&self) -> String {
            let id = self.target_id;
            match self.endpoint {
                PolicyEndpoint::ProjectPeople => format!("/projects/{id}/access-policies/people"),
                PolicyEndpoint::ProjectMachineAccounts => {
                    format!("/projects/{id}/access-policies/service-accounts")
                }
                PolicyEndpoint::MachineAccountPeople => {
                    format!("/service-accounts/{id}/access-policies/people")
                }
                PolicyEndpoint::Secret => format!("/secrets/{id}/access-policies"),
            }
        }

        /// The lists the endpoint holds, as `(users, groups, machine accounts)` flags.
        fn holds(&self) -> (bool, bool, bool) {
            match self.endpoint {
                PolicyEndpoint::ProjectPeople | PolicyEndpoint::MachineAccountPeople => {
                    (true, true, false)
                }
                PolicyEndpoint::ProjectMachineAccounts => (false, false, true),
                PolicyEndpoint::Secret => (true, true, true),
            }
        }

        /// Builds a JSON object from the lists the endpoint holds. `keys` names each list.
        fn json(&self, p: &AccessPolicies, keys: [&str; 3], id_keys: [&str; 3]) -> Value {
            let (users, groups, machine_accounts) = self.holds();
            let mut object = serde_json::Map::new();
            for (held, key, id_key, entries) in [
                (users, keys[0], id_keys[0], &p.users),
                (groups, keys[1], id_keys[1], &p.groups),
                (machine_accounts, keys[2], id_keys[2], &p.machine_accounts),
            ] {
                if held {
                    let list: Vec<Value> = entries
                        .iter()
                        .map(|e| {
                            json!({
                                id_key: e.grantee_id,
                                "read": true,
                                "write": e.permission.write(),
                            })
                        })
                        .collect();
                    object.insert(key.to_string(), list.into());
                }
            }
            object.into()
        }

        fn response_json(&self, p: &AccessPolicies) -> Value {
            self.json(
                p,
                [
                    "userAccessPolicies",
                    "groupAccessPolicies",
                    "serviceAccountAccessPolicies",
                ],
                ["organizationUserId", "groupId", "serviceAccountId"],
            )
        }

        fn request_json(&self, p: &AccessPolicies) -> Value {
            self.json(
                p,
                [
                    "userAccessPolicyRequests",
                    "groupAccessPolicyRequests",
                    "serviceAccountAccessPolicyRequests",
                ],
                ["granteeId", "granteeId", "granteeId"],
            )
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
