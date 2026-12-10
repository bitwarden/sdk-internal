//! Machine account management for signed-in organization members.

use bitwarden_api_api::models::{
    BulkDeleteResponseModel, ServiceAccountCreateRequestModel, ServiceAccountResponseModel,
    ServiceAccountSecretsDetailsResponseModel, ServiceAccountUpdateRequestModel,
};
use bitwarden_core::{
    OrganizationId,
    key_management::{KeySlotIds, SymmetricKeySlotId},
    require,
};
use bitwarden_crypto::{Decryptable, EncString, KeyStoreContext, PrimitiveEncryptable};
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use crate::{
    SecretsManagerClient,
    error::{SecretsManagerError, validate_only_whitespaces},
};

#[cfg(test)]
mod tests;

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

/// Fetches one machine account.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountGetRequest {
    /// ID of the machine account
    pub id: Uuid,
}

/// Lists the machine accounts the caller can see in an organization.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountsListRequest {
    /// Organization to list machine accounts for
    pub organization_id: Uuid,
}

/// Renames a machine account.
#[derive(Serialize, Deserialize, Debug, JsonSchema, Validate)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountPutRequest {
    /// ID of the machine account
    pub id: Uuid,
    /// Organization that owns the machine account
    pub organization_id: Uuid,
    /// New plaintext name
    #[validate(length(min = 1, max = 500), custom(function = validate_only_whitespaces))]
    pub name: String,
}

/// Deletes machine accounts.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountsDeleteRequest {
    /// IDs of the machine accounts to delete
    pub ids: Vec<Uuid>,
}

/// A machine account with its name decrypted.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountResponse {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub creation_date: DateTime<Utc>,
    pub revision_date: DateTime<Utc>,
}

/// A list of machine accounts.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountsResponse {
    pub data: Vec<MachineAccountResponse>,
}

/// Per-ID outcome of a bulk delete.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountsDeleteResponse {
    pub data: Vec<MachineAccountDeleteResponse>,
}

/// Outcome of deleting one machine account. `error` is set when the server refused it.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineAccountDeleteResponse {
    pub id: Uuid,
    pub error: Option<String>,
}

impl MachineAccountResponse {
    fn from_parts(
        id: Option<Uuid>,
        organization_id: Option<Uuid>,
        name: Option<String>,
        creation_date: Option<String>,
        revision_date: Option<String>,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> Result<Self, SecretsManagerError> {
        let organization_id = require!(organization_id);
        let key = SymmetricKeySlotId::Organization(OrganizationId::new(organization_id));
        let name = require!(name).parse::<EncString>()?.decrypt(ctx, key)?;

        Ok(Self {
            id: require!(id),
            organization_id,
            name,
            creation_date: require!(creation_date).parse()?,
            revision_date: require!(revision_date).parse()?,
        })
    }

    pub(crate) fn process_response(
        r: ServiceAccountResponseModel,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> Result<Self, SecretsManagerError> {
        Self::from_parts(
            r.id,
            r.organization_id,
            r.name,
            r.creation_date,
            r.revision_date,
            ctx,
        )
    }

    fn process_details(
        r: ServiceAccountSecretsDetailsResponseModel,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> Result<Self, SecretsManagerError> {
        Self::from_parts(
            r.id,
            r.organization_id,
            r.name,
            r.creation_date,
            r.revision_date,
            ctx,
        )
    }
}

fn encrypt_name(
    client: &SecretsManagerClient,
    key: SymmetricKeySlotId,
    name: &str,
) -> Result<String, SecretsManagerError> {
    let key_store = client.client().internal.get_key_store();
    Ok(name
        .trim()
        .encrypt(&mut key_store.context(), key)?
        .to_string())
}

/// Resolves the organization key for an existing machine account, rejecting a caller-supplied
/// organization that differs from the machine account's own. Encrypting with another
/// organization's key would leak that key to anyone holding data meant for this account.
pub(crate) async fn machine_account_org_key(
    client: &SecretsManagerClient,
    machine_account_id: Uuid,
    organization_id: Uuid,
) -> Result<SymmetricKeySlotId, SecretsManagerError> {
    let res = client
        .client()
        .internal
        .get_api_configurations()
        .api_client
        .service_accounts_api()
        .get_by_service_account_id(machine_account_id)
        .await?;

    let actual = require!(res.organization_id);
    if actual != organization_id {
        return Err(SecretsManagerError::InvalidRequest(format!(
            "machine account {machine_account_id} belongs to organization {actual}, not {organization_id}"
        )));
    }
    client.org_key(OrganizationId::new(actual))
}

pub(crate) async fn create_machine_account(
    client: &SecretsManagerClient,
    input: &MachineAccountCreateRequest,
) -> Result<MachineAccountResponse, SecretsManagerError> {
    input.validate()?;
    let key = client.org_key(OrganizationId::new(input.organization_id))?;
    let name = encrypt_name(client, key, &input.name)?;

    let core = client.client();
    let res = core
        .internal
        .get_api_configurations()
        .api_client
        .service_accounts_api()
        .create(
            input.organization_id,
            Some(ServiceAccountCreateRequestModel { name }),
        )
        .await?;

    MachineAccountResponse::process_response(res, &mut core.internal.get_key_store().context())
}

pub(crate) async fn get_machine_account(
    client: &SecretsManagerClient,
    input: &MachineAccountGetRequest,
) -> Result<MachineAccountResponse, SecretsManagerError> {
    let core = client.client();
    let res = core
        .internal
        .get_api_configurations()
        .api_client
        .service_accounts_api()
        .get_by_service_account_id(input.id)
        .await?;

    MachineAccountResponse::process_response(res, &mut core.internal.get_key_store().context())
}

pub(crate) async fn list_machine_accounts(
    client: &SecretsManagerClient,
    input: &MachineAccountsListRequest,
) -> Result<MachineAccountsResponse, SecretsManagerError> {
    let core = client.client();
    let res = core
        .internal
        .get_api_configurations()
        .api_client
        .service_accounts_api()
        .list_by_organization(input.organization_id, None)
        .await?;

    let mut ctx = core.internal.get_key_store().context();
    Ok(MachineAccountsResponse {
        data: res
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|r| MachineAccountResponse::process_details(r, &mut ctx))
            .collect::<Result<_, _>>()?,
    })
}

pub(crate) async fn update_machine_account(
    client: &SecretsManagerClient,
    input: &MachineAccountPutRequest,
) -> Result<MachineAccountResponse, SecretsManagerError> {
    input.validate()?;
    let key = machine_account_org_key(client, input.id, input.organization_id).await?;
    let name = encrypt_name(client, key, &input.name)?;

    let core = client.client();
    let res = core
        .internal
        .get_api_configurations()
        .api_client
        .service_accounts_api()
        .update(input.id, Some(ServiceAccountUpdateRequestModel { name }))
        .await?;

    MachineAccountResponse::process_response(res, &mut core.internal.get_key_store().context())
}

pub(crate) async fn delete_machine_accounts(
    client: &SecretsManagerClient,
    input: MachineAccountsDeleteRequest,
) -> Result<MachineAccountsDeleteResponse, SecretsManagerError> {
    let res = client
        .client()
        .internal
        .get_api_configurations()
        .api_client
        .service_accounts_api()
        .bulk_delete(Some(input.ids))
        .await?;

    Ok(MachineAccountsDeleteResponse {
        data: res
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|r: BulkDeleteResponseModel| {
                Ok(MachineAccountDeleteResponse {
                    id: require!(r.id),
                    error: r.error,
                })
            })
            .collect::<Result<_, SecretsManagerError>>()?,
    })
}
