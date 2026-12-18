use bitwarden_api_api::models::{
    AccessPolicyRequest, GroupAccessPolicyResponseModel, PeopleAccessPoliciesRequestModel,
    ProjectServiceAccountsAccessPoliciesRequestModel, SecretAccessPoliciesRequestsModel,
    SecretAccessPoliciesResponseModel, ServiceAccountAccessPolicyResponseModel,
    UserAccessPolicyResponseModel,
};
use bitwarden_core::require;
use uuid::Uuid;

use super::{
    AccessPolicies, AccessPoliciesClient, AccessPolicyEntry, AccessPolicyGranteeType,
    AccessPolicyPermission, AccessPolicyTargetType,
};
use crate::error::SecretsManagerError;

/// One server endpoint that holds a list (or lists) of access policies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PolicyEndpoint {
    /// Users and groups on a project
    ProjectPeople,
    /// Machine accounts on a project
    ProjectMachineAccounts,
    /// Users and groups on a machine account
    MachineAccountPeople,
    /// Users, groups and machine accounts on a secret
    Secret,
}

impl PolicyEndpoint {
    /// The endpoint that holds `grantee_type` grants on `target_type`.
    pub(super) fn for_grantee(
        target_type: AccessPolicyTargetType,
        grantee_type: AccessPolicyGranteeType,
    ) -> Result<Self, SecretsManagerError> {
        use AccessPolicyGranteeType::MachineAccount as MachineAccountGrantee;
        match (target_type, grantee_type) {
            (AccessPolicyTargetType::Project, MachineAccountGrantee) => {
                Ok(Self::ProjectMachineAccounts)
            }
            (AccessPolicyTargetType::Project, _) => Ok(Self::ProjectPeople),
            (AccessPolicyTargetType::MachineAccount, MachineAccountGrantee) => {
                Err(SecretsManagerError::InvalidRequest(
                    "machine accounts cannot be granted access to a machine account".to_string(),
                ))
            }
            (AccessPolicyTargetType::MachineAccount, _) => Ok(Self::MachineAccountPeople),
            (AccessPolicyTargetType::Secret, _) => Ok(Self::Secret),
        }
    }

    /// Reads the endpoint. Lists it doesn't hold are empty.
    pub(super) async fn read(
        self,
        client: &AccessPoliciesClient,
        id: Uuid,
    ) -> Result<AccessPolicies, SecretsManagerError> {
        let api = client.api_configurations.api_client.access_policies_api();
        match self {
            Self::ProjectPeople => {
                let p = api.get_project_people_access_policies(id).await?;
                people_policies(p.user_access_policies, p.group_access_policies)
            }
            Self::ProjectMachineAccounts => {
                let p = api.get_project_service_accounts_access_policies(id).await?;
                machine_account_policies(p.service_account_access_policies)
            }
            Self::MachineAccountPeople => {
                let p = api.get_service_account_people_access_policies(id).await?;
                people_policies(p.user_access_policies, p.group_access_policies)
            }
            Self::Secret => api.get_secret_access_policies(id).await?.try_into(),
        }
    }

    /// Replaces the lists the endpoint holds with those in `policies` and returns the lists as
    /// stored, mapped from the response.
    pub(super) async fn write(
        self,
        client: &AccessPoliciesClient,
        id: Uuid,
        policies: &AccessPolicies,
    ) -> Result<AccessPolicies, SecretsManagerError> {
        let api = client.api_configurations.api_client.access_policies_api();
        match self {
            Self::ProjectPeople => {
                let p = api
                    .put_project_people_access_policies(id, Some(people_request(policies)))
                    .await?;
                people_policies(p.user_access_policies, p.group_access_policies)
            }
            Self::ProjectMachineAccounts => {
                let request = ProjectServiceAccountsAccessPoliciesRequestModel {
                    service_account_access_policy_requests: Some(to_requests(
                        &policies.machine_accounts,
                    )),
                };
                let p = api
                    .put_project_service_accounts_access_policies(id, Some(request))
                    .await?;
                machine_account_policies(p.service_account_access_policies)
            }
            Self::MachineAccountPeople => {
                let p = api
                    .put_service_account_people_access_policies(id, Some(people_request(policies)))
                    .await?;
                people_policies(p.user_access_policies, p.group_access_policies)
            }
            Self::Secret => {
                let request = SecretAccessPoliciesRequestsModel {
                    user_access_policy_requests: Some(to_requests(&policies.users)),
                    group_access_policy_requests: Some(to_requests(&policies.groups)),
                    service_account_access_policy_requests: Some(to_requests(
                        &policies.machine_accounts,
                    )),
                };
                api.put_secret_access_policies(id, Some(request))
                    .await?
                    .try_into()
            }
        }
    }
}

fn permission(
    read: Option<bool>,
    write: Option<bool>,
) -> Result<AccessPolicyPermission, SecretsManagerError> {
    AccessPolicyPermission::from_flags(require!(read), require!(write))
}

impl TryFrom<UserAccessPolicyResponseModel> for AccessPolicyEntry {
    type Error = SecretsManagerError;

    fn try_from(p: UserAccessPolicyResponseModel) -> Result<Self, Self::Error> {
        Ok(Self {
            grantee_id: require!(p.organization_user_id),
            permission: permission(p.read, p.write)?,
        })
    }
}

impl TryFrom<GroupAccessPolicyResponseModel> for AccessPolicyEntry {
    type Error = SecretsManagerError;

    fn try_from(p: GroupAccessPolicyResponseModel) -> Result<Self, Self::Error> {
        Ok(Self {
            grantee_id: require!(p.group_id),
            permission: permission(p.read, p.write)?,
        })
    }
}

impl TryFrom<ServiceAccountAccessPolicyResponseModel> for AccessPolicyEntry {
    type Error = SecretsManagerError;

    fn try_from(p: ServiceAccountAccessPolicyResponseModel) -> Result<Self, Self::Error> {
        Ok(Self {
            grantee_id: require!(p.service_account_id),
            permission: permission(p.read, p.write)?,
        })
    }
}

fn map_entries<T>(list: Option<Vec<T>>) -> Result<Vec<AccessPolicyEntry>, SecretsManagerError>
where
    T: TryInto<AccessPolicyEntry, Error = SecretsManagerError>,
{
    list.unwrap_or_default()
        .into_iter()
        .map(T::try_into)
        .collect()
}

fn people_policies(
    users: Option<Vec<UserAccessPolicyResponseModel>>,
    groups: Option<Vec<GroupAccessPolicyResponseModel>>,
) -> Result<AccessPolicies, SecretsManagerError> {
    Ok(AccessPolicies {
        users: map_entries(users)?,
        groups: map_entries(groups)?,
        machine_accounts: Vec::new(),
    })
}

fn machine_account_policies(
    machine_accounts: Option<Vec<ServiceAccountAccessPolicyResponseModel>>,
) -> Result<AccessPolicies, SecretsManagerError> {
    Ok(AccessPolicies {
        machine_accounts: map_entries(machine_accounts)?,
        ..Default::default()
    })
}

impl TryFrom<SecretAccessPoliciesResponseModel> for AccessPolicies {
    type Error = SecretsManagerError;

    fn try_from(p: SecretAccessPoliciesResponseModel) -> Result<Self, Self::Error> {
        Ok(Self {
            users: map_entries(p.user_access_policies)?,
            groups: map_entries(p.group_access_policies)?,
            machine_accounts: map_entries(p.service_account_access_policies)?,
        })
    }
}

impl From<&AccessPolicyEntry> for AccessPolicyRequest {
    fn from(e: &AccessPolicyEntry) -> Self {
        Self {
            grantee_id: e.grantee_id,
            read: true,
            write: e.permission.write(),
        }
    }
}

fn to_requests(entries: &[AccessPolicyEntry]) -> Vec<AccessPolicyRequest> {
    entries.iter().map(Into::into).collect()
}

fn people_request(policies: &AccessPolicies) -> PeopleAccessPoliciesRequestModel {
    PeopleAccessPoliciesRequestModel {
        user_access_policy_requests: Some(to_requests(&policies.users)),
        group_access_policy_requests: Some(to_requests(&policies.groups)),
    }
}
