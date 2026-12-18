use bitwarden_api_api::models::PotentialGranteeResponseModel;
use bitwarden_core::{OrganizationId, require};
use bitwarden_crypto::{Decryptable, EncString};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::AccessPoliciesClient;
use crate::{error::SecretsManagerError, org_key::org_key};

/// The kind of grantee to list. Wire names are prefixed for the same reason as
/// [AccessPolicyTargetType](super::AccessPolicyTargetType).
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

/// The kind of a potential grantee. Wire names are prefixed for the same reason as
/// [AccessPolicyTargetType](super::AccessPolicyTargetType).
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema, Clone, Copy, PartialEq, Eq)]
pub enum PotentialGranteeKind {
    #[serde(rename = "kindUser")]
    User,
    #[serde(rename = "kindGroup")]
    Group,
    #[serde(rename = "kindMachineAccount")]
    MachineAccount,
    #[serde(rename = "kindProject")]
    Project,
}

impl TryFrom<&str> for PotentialGranteeKind {
    type Error = SecretsManagerError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "user" => Ok(Self::User),
            "group" => Ok(Self::Group),
            "serviceAccount" => Ok(Self::MachineAccount),
            "project" => Ok(Self::Project),
            other => Err(SecretsManagerError::InvalidResponse(format!(
                "unknown potential grantee type: {other}"
            ))),
        }
    }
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
    pub r#type: PotentialGranteeKind,
    pub name: Option<String>,
    pub email: Option<String>,
}

impl AccessPoliciesClient {
    /// Lists who or what can be granted access in an organization. Machine account and project
    /// names are decrypted with the organization key.
    pub async fn potential_grantees(
        &self,
        input: &PotentialGranteesRequest,
    ) -> Result<PotentialGranteesResponse, SecretsManagerError> {
        let org = input.organization_id;
        let api = self.api_configurations.api_client.access_policies_api();
        let res = match input.grantee_type {
            PotentialGranteeType::People => api.get_people_potential_grantees(org).await?,
            PotentialGranteeType::MachineAccounts => {
                api.get_service_accounts_potential_grantees(org).await?
            }
            PotentialGranteeType::Projects => api.get_project_potential_grantees(org).await?,
        };

        let name_key = match input.grantee_type {
            PotentialGranteeType::People => None,
            PotentialGranteeType::MachineAccounts | PotentialGranteeType::Projects => {
                Some(org_key(&self.key_store, OrganizationId::new(org))?)
            }
        };

        let mut ctx = self.key_store.context();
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
                        r#type: PotentialGranteeKind::try_from(require!(g.r#type).as_str())?,
                        name,
                        email: g.email,
                    })
                })
                .collect::<Result<_, SecretsManagerError>>()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use uuid::Uuid;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use super::*;
    use crate::org_key::test_support::{client_with_org_key, encrypt};

    #[tokio::test]
    async fn potential_grantees_decrypt_machine_account_names() {
        let server = MockServer::start().await;
        let org = Uuid::new_v4();
        let client = client_with_org_key(&server, org);

        Mock::given(method("GET"))
            .and(path(format!(
                "/organizations/{org}/access-policies/service-accounts/potential-grantees"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{
                    "id": Uuid::new_v4(),
                    "type": "serviceAccount",
                    "name": encrypt(&client, org, "ci"),
                }]
            })))
            .mount(&server)
            .await;

        let res = client
            .access_policies()
            .potential_grantees(&PotentialGranteesRequest {
                organization_id: org,
                grantee_type: PotentialGranteeType::MachineAccounts,
            })
            .await
            .unwrap();
        assert_eq!(res.data[0].name.as_deref(), Some("ci"));
        assert_eq!(res.data[0].r#type, PotentialGranteeKind::MachineAccount);
    }

    #[tokio::test]
    async fn unknown_potential_grantee_type_is_rejected() {
        let server = MockServer::start().await;
        let org = Uuid::new_v4();
        let client = client_with_org_key(&server, org);

        Mock::given(method("GET"))
            .and(path(format!(
                "/organizations/{org}/access-policies/people/potential-grantees"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{ "id": Uuid::new_v4(), "type": "robot" }]
            })))
            .mount(&server)
            .await;

        let err = client
            .access_policies()
            .potential_grantees(&PotentialGranteesRequest {
                organization_id: org,
                grantee_type: PotentialGranteeType::People,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, SecretsManagerError::InvalidResponse(_)));
    }
}
