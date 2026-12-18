//! Access policies on projects, machine accounts and secrets.
//!
//! Policies are plaintext, so no organization key is needed to read or write them.

use std::sync::Arc;

use bitwarden_api_api::models::{
    AccessPolicyRequest, GroupAccessPolicyResponseModel, PeopleAccessPoliciesRequestModel,
    SecretAccessPoliciesResponseModel, ServiceAccountAccessPolicyResponseModel,
    UserAccessPolicyResponseModel,
};
use bitwarden_core::{FromClient, client::ApiConfigurations, key_management::KeySlotIds, require};
use bitwarden_crypto::KeyStore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{SecretsManagerClient, error::SecretsManagerError};

mod add_grant;
mod get;
mod grant;
mod potential_grantees;
mod put;
mod remove_grant;
mod update_grant;

pub use get::AccessPoliciesGetRequest;
pub use grant::{
    AccessPolicyGrant, AccessPolicyGrantRemoveRequest, AccessPolicyGrantRemoveResponse,
    AccessPolicyGranteeType,
};
pub use potential_grantees::{
    PotentialGranteeKind, PotentialGranteeResponse, PotentialGranteeType, PotentialGranteesRequest,
    PotentialGranteesResponse,
};
pub use put::AccessPoliciesPutRequest;

/// Reads and replaces access policies.
#[derive(FromClient)]
pub struct AccessPoliciesClient {
    pub(crate) key_store: KeyStore<KeySlotIds>,
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

impl SecretsManagerClient {
    /// Get access to the Access Policies API
    pub fn access_policies(&self) -> AccessPoliciesClient {
        AccessPoliciesClient::from_client(self.client())
    }
}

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

const MACHINE_ACCOUNT_ON_MACHINE_ACCOUNT: &str =
    "machine accounts cannot be granted access to a machine account";

/// What a grantee can do with the target.
///
/// The wire names are prefixed for the same reason as [AccessPolicyTargetType].
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema, Clone, Copy, PartialEq, Eq)]
pub enum AccessPolicyPermission {
    #[serde(rename = "canRead")]
    Read,
    #[serde(rename = "canReadWrite")]
    ReadWrite,
}

impl AccessPolicyPermission {
    fn from_flags(read: bool, write: bool) -> Result<Self, SecretsManagerError> {
        match (read, write) {
            (true, true) => Ok(Self::ReadWrite),
            (true, false) => Ok(Self::Read),
            _ => Err(SecretsManagerError::InvalidResponse(format!(
                "unsupported access policy permission: read={read}, write={write}"
            ))),
        }
    }

    fn write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// One grant. `grantee_id` is an organization user ID, group ID or machine account ID, depending
/// on which list the entry is in.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessPolicyEntry {
    pub grantee_id: Uuid,
    pub permission: AccessPolicyPermission,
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

fn user_entry(p: UserAccessPolicyResponseModel) -> Result<AccessPolicyEntry, SecretsManagerError> {
    Ok(AccessPolicyEntry {
        grantee_id: require!(p.organization_user_id),
        permission: AccessPolicyPermission::from_flags(require!(p.read), require!(p.write))?,
    })
}

fn group_entry(
    p: GroupAccessPolicyResponseModel,
) -> Result<AccessPolicyEntry, SecretsManagerError> {
    Ok(AccessPolicyEntry {
        grantee_id: require!(p.group_id),
        permission: AccessPolicyPermission::from_flags(require!(p.read), require!(p.write))?,
    })
}

fn machine_account_entry(
    p: ServiceAccountAccessPolicyResponseModel,
) -> Result<AccessPolicyEntry, SecretsManagerError> {
    Ok(AccessPolicyEntry {
        grantee_id: require!(p.service_account_id),
        permission: AccessPolicyPermission::from_flags(require!(p.read), require!(p.write))?,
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
            read: true,
            write: e.permission.write(),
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
