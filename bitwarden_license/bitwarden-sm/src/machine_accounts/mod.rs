//! Machine account management for signed-in organization members.

use std::sync::Arc;

use bitwarden_api_api::models::{
    ServiceAccountResponseModel, ServiceAccountSecretsDetailsResponseModel,
};
use bitwarden_core::{
    FromClient, OrganizationId,
    client::ApiConfigurations,
    key_management::{KeySlotIds, SymmetricKeySlotId},
    require,
};
use bitwarden_crypto::{Decryptable, EncString, KeyStore, KeyStoreContext, PrimitiveEncryptable};
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{SecretsManagerClient, error::SecretsManagerError, org_key::org_key};

mod create;
mod delete;
mod get;
mod list;
mod update;

pub use create::MachineAccountCreateRequest;
pub use delete::MachineAccountsDeleteRequest;
pub use get::MachineAccountGetRequest;
pub use list::MachineAccountsListRequest;
pub use update::MachineAccountPutRequest;

/// Manages machine accounts.
#[derive(FromClient)]
pub struct MachineAccountsClient {
    pub(crate) key_store: KeyStore<KeySlotIds>,
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

impl SecretsManagerClient {
    /// Get access to the Machine Accounts API
    pub fn machine_accounts(&self) -> MachineAccountsClient {
        MachineAccountsClient::from_client(self.client())
    }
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
    key_store: &KeyStore<KeySlotIds>,
    key: SymmetricKeySlotId,
    name: &str,
) -> Result<String, SecretsManagerError> {
    Ok(name
        .trim()
        .encrypt(&mut key_store.context(), key)?
        .to_string())
}

/// Resolves the organization key for an existing machine account, rejecting a caller-supplied
/// organization that differs from the machine account's own. Encrypting with another
/// organization's key would leak that key to anyone holding data meant for this account.
pub(crate) async fn machine_account_org_key(
    api_configurations: &ApiConfigurations,
    key_store: &KeyStore<KeySlotIds>,
    machine_account_id: Uuid,
    organization_id: Uuid,
) -> Result<SymmetricKeySlotId, SecretsManagerError> {
    let res = api_configurations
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
    org_key(key_store, OrganizationId::new(actual))
}
