//! Access policies on projects, machine accounts and secrets.
//!
//! Policies are plaintext, so no organization key is needed to read or write them.

use bitwarden_api_api::models::{
    AccessPolicyRequest, GroupAccessPolicyResponseModel, PeopleAccessPoliciesRequestModel,
    PotentialGranteeResponseModel, ProjectServiceAccountsAccessPoliciesRequestModel,
    SecretAccessPoliciesRequestsModel, SecretAccessPoliciesResponseModel,
    ServiceAccountAccessPolicyResponseModel, UserAccessPolicyResponseModel,
};
use bitwarden_core::{OrganizationId, require};
use bitwarden_crypto::{Decryptable, EncString};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{SecretsManagerClient, error::SecretsManagerError};

#[cfg(test)]
mod tests;

/// The kind of object a set of access policies is attached to.
///
/// The prefixed wire names give unique constant names in generated bindings, where bare names
/// such as `Projects` would clash with existing types.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema, Clone, Copy, PartialEq, Eq)]
pub enum AccessPolicyTargetType {
    #[serde(rename = "targetProject")]
    Project,
    #[serde(rename = "targetMachineAccount")]
    MachineAccount,
    #[serde(rename = "targetSecret")]
    Secret,
}

/// One grant. `grantee_id` is an organization user ID, group ID or machine account ID, depending
/// on which list the entry is in.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessPolicyEntry {
    pub grantee_id: Uuid,
    pub read: bool,
    pub write: bool,
}

/// The access policies on one target. A put replaces every list, so an empty list removes all
/// grants of that kind.
#[derive(Serialize, Deserialize, Debug, JsonSchema, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessPolicies {
    /// Grants to organization users
    pub users: Vec<AccessPolicyEntry>,
    /// Grants to groups
    pub groups: Vec<AccessPolicyEntry>,
    /// Grants to machine accounts; must be empty on machine account targets
    pub machine_accounts: Vec<AccessPolicyEntry>,
}

/// Reads the access policies on a target.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessPoliciesGetRequest {
    pub target_type: AccessPolicyTargetType,
    pub target_id: Uuid,
}

/// Replaces the access policies on a target. Returns the policies as stored on the server.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessPoliciesPutRequest {
    pub target_type: AccessPolicyTargetType,
    pub target_id: Uuid,
    pub policies: AccessPolicies,
}

/// The kind of grantee to list. Wire names are prefixed for the same reason as
/// [AccessPolicyTargetType].
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema, Clone, Copy, PartialEq, Eq)]
pub enum PotentialGranteeType {
    /// Users and groups
    #[serde(rename = "granteePeople")]
    People,
    #[serde(rename = "granteeMachineAccounts")]
    MachineAccounts,
    #[serde(rename = "granteeProjects")]
    Projects,
}

/// Lists who or what can be granted access in an organization.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PotentialGranteesRequest {
    pub organization_id: Uuid,
    pub grantee_type: PotentialGranteeType,
}

/// A list of potential grantees.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PotentialGranteesResponse {
    pub data: Vec<PotentialGranteeResponse>,
}

/// A potential grantee. Machine account and project names are decrypted.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PotentialGranteeResponse {
    pub id: Uuid,
    /// Server grantee type, such as `user`, `group`, `serviceAccount` or `project`
    pub r#type: String,
    pub name: Option<String>,
    pub email: Option<String>,
}

fn user_entry(p: UserAccessPolicyResponseModel) -> Result<AccessPolicyEntry, SecretsManagerError> {
    Ok(AccessPolicyEntry {
        grantee_id: require!(p.organization_user_id),
        read: require!(p.read),
        write: require!(p.write),
    })
}

fn group_entry(
    p: GroupAccessPolicyResponseModel,
) -> Result<AccessPolicyEntry, SecretsManagerError> {
    Ok(AccessPolicyEntry {
        grantee_id: require!(p.group_id),
        read: require!(p.read),
        write: require!(p.write),
    })
}

fn machine_account_entry(
    p: ServiceAccountAccessPolicyResponseModel,
) -> Result<AccessPolicyEntry, SecretsManagerError> {
    Ok(AccessPolicyEntry {
        grantee_id: require!(p.service_account_id),
        read: require!(p.read),
        write: require!(p.write),
    })
}

fn map_entries<T>(
    list: Option<Vec<T>>,
    f: fn(T) -> Result<AccessPolicyEntry, SecretsManagerError>,
) -> Result<Vec<AccessPolicyEntry>, SecretsManagerError> {
    list.unwrap_or_default().into_iter().map(f).collect()
}

fn to_requests(entries: &[AccessPolicyEntry]) -> Vec<AccessPolicyRequest> {
    entries
        .iter()
        .map(|e| AccessPolicyRequest {
            grantee_id: e.grantee_id,
            read: e.read,
            write: e.write,
        })
        .collect()
}

fn secret_policies(
    p: SecretAccessPoliciesResponseModel,
) -> Result<AccessPolicies, SecretsManagerError> {
    Ok(AccessPolicies {
        users: map_entries(p.user_access_policies, user_entry)?,
        groups: map_entries(p.group_access_policies, group_entry)?,
        machine_accounts: map_entries(p.service_account_access_policies, machine_account_entry)?,
    })
}

fn people_request(policies: &AccessPolicies) -> PeopleAccessPoliciesRequestModel {
    PeopleAccessPoliciesRequestModel {
        user_access_policy_requests: Some(to_requests(&policies.users)),
        group_access_policy_requests: Some(to_requests(&policies.groups)),
    }
}

pub(crate) async fn get_access_policies(
    client: &SecretsManagerClient,
    input: &AccessPoliciesGetRequest,
) -> Result<AccessPolicies, SecretsManagerError> {
    let config = client.client().internal.get_api_configurations();
    let api = config.api_client.access_policies_api();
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

pub(crate) async fn put_access_policies(
    client: &SecretsManagerClient,
    input: &AccessPoliciesPutRequest,
) -> Result<AccessPolicies, SecretsManagerError> {
    let id = input.target_id;
    let policies = &input.policies;

    let config = client.client().internal.get_api_configurations();
    let api = config.api_client.access_policies_api();

    // The result is built from the PUT responses rather than re-read: a caller who removed their
    // own grant can no longer read the target, so a follow-up GET would fail after the writes landed.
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
                    "machine accounts cannot be granted access to a machine account".to_string(),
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

pub(crate) async fn list_potential_grantees(
    client: &SecretsManagerClient,
    input: &PotentialGranteesRequest,
) -> Result<PotentialGranteesResponse, SecretsManagerError> {
    let org = input.organization_id;
    let res = {
        let config = client.client().internal.get_api_configurations();
        let api = config.api_client.access_policies_api();
        match input.grantee_type {
            PotentialGranteeType::People => api.get_people_potential_grantees(org).await?,
            PotentialGranteeType::MachineAccounts => {
                api.get_service_accounts_potential_grantees(org).await?
            }
            PotentialGranteeType::Projects => api.get_project_potential_grantees(org).await?,
        }
    };

    let name_key = match input.grantee_type {
        PotentialGranteeType::People => None,
        PotentialGranteeType::MachineAccounts | PotentialGranteeType::Projects => {
            Some(client.org_key(OrganizationId::new(org))?)
        }
    };

    let mut ctx = client.client().internal.get_key_store().context();
    Ok(PotentialGranteesResponse {
        data: res
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|g: PotentialGranteeResponseModel| {
                let name = match (name_key, g.name) {
                    (Some(key), Some(name)) => {
                        Some(name.parse::<EncString>()?.decrypt(&mut ctx, key)?)
                    }
                    (_, name) => name,
                };
                Ok(PotentialGranteeResponse {
                    id: require!(g.id),
                    r#type: require!(g.r#type),
                    name,
                    email: g.email,
                })
            })
            .collect::<Result<_, SecretsManagerError>>()?,
    })
}
