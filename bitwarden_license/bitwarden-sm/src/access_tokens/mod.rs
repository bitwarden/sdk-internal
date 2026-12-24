//! Machine account access tokens.

use std::fmt;

use bitwarden_access_token::{AccessTokenKind, make_access_token_secrets};
use bitwarden_api_api::models::{
    AccessTokenCreateRequestModel, AccessTokenResponseModel, RevokeAccessTokensRequest,
};
use bitwarden_core::{OrganizationId, key_management::SymmetricKeySlotId, require};
use bitwarden_crypto::{Decryptable, EncString, PrimitiveEncryptable};
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use crate::{
    SecretsManagerClient,
    error::{SecretsManagerError, validate_only_whitespaces},
    machine_accounts::machine_account_org_key,
};

#[cfg(test)]
mod tests;

/// Mints a new access token for a machine account.
#[derive(Serialize, Deserialize, Debug, JsonSchema, Validate)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokenCreateRequest {
    /// Organization that owns the machine account
    pub organization_id: Uuid,
    /// Machine account the token authenticates as
    pub machine_account_id: Uuid,
    /// Plaintext name, encrypted with the organization key before it is sent
    #[validate(length(min = 1, max = 200), custom(function = validate_only_whitespaces))]
    pub name: String,
    /// Expiry; `None` never expires
    pub expire_at: Option<DateTime<Utc>>,
}

/// The newly minted token. `access_token` is only available here; the server cannot return it
/// again.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokenCreateResponse {
    pub id: Uuid,
    pub name: String,
    pub expire_at: Option<DateTime<Utc>>,
    pub creation_date: DateTime<Utc>,
    /// The full `0.<id>.<client-secret>:<key>` token
    pub access_token: String,
}

impl fmt::Debug for AccessTokenCreateResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokenCreateResponse")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("expire_at", &self.expire_at)
            .field("creation_date", &self.creation_date)
            .finish_non_exhaustive()
    }
}

/// Lists a machine account's access tokens.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokensListRequest {
    /// Organization that owns the machine account, needed to decrypt token names
    pub organization_id: Uuid,
    pub machine_account_id: Uuid,
}

/// A list of access tokens.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokensResponse {
    pub data: Vec<AccessTokenResponse>,
}

/// Access token metadata. The token value itself is never returned.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokenResponse {
    pub id: Uuid,
    pub name: String,
    pub scopes: Vec<String>,
    pub expire_at: Option<DateTime<Utc>>,
    pub creation_date: DateTime<Utc>,
    pub revision_date: DateTime<Utc>,
}

/// Revokes access tokens of a machine account.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokensRevokeRequest {
    pub machine_account_id: Uuid,
    /// IDs of the access tokens to revoke
    pub ids: Vec<Uuid>,
}

/// Empty response from a revoke.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokensRevokeResponse {}

fn parse_optional_date(
    value: Option<String>,
) -> Result<Option<DateTime<Utc>>, SecretsManagerError> {
    Ok(value.map(|v| v.parse()).transpose()?)
}

fn decrypt_name(
    client: &SecretsManagerClient,
    key: SymmetricKeySlotId,
    name: Option<String>,
) -> Result<String, SecretsManagerError> {
    let mut ctx = client.client().internal.get_key_store().context();
    Ok(require!(name)
        .parse::<EncString>()?
        .decrypt(&mut ctx, key)?)
}

pub(crate) async fn create_access_token(
    client: &SecretsManagerClient,
    input: &AccessTokenCreateRequest,
) -> Result<AccessTokenCreateResponse, SecretsManagerError> {
    input.validate()?;
    let key =
        machine_account_org_key(client, input.machine_account_id, input.organization_id).await?;

    let (secrets, name) = {
        let mut ctx = client.client().internal.get_key_store().context();
        let secrets = make_access_token_secrets(&mut ctx, key, AccessTokenKind::SecretsManager)?;
        let name = input.name.trim().encrypt(&mut ctx, key)?.to_string();
        (secrets, name)
    };

    let request = AccessTokenCreateRequestModel {
        name,
        encrypted_payload: secrets.encrypted_payload.to_string(),
        key: secrets.key.to_string(),
        expire_at: input.expire_at.map(|d| d.to_rfc3339()),
    };

    let res = client
        .client()
        .internal
        .get_api_configurations()
        .api_client
        .service_accounts_api()
        .create_access_token(input.machine_account_id, Some(request))
        .await?;

    let id = require!(res.id);
    let client_secret = require!(res.client_secret);

    Ok(AccessTokenCreateResponse {
        id,
        name: decrypt_name(client, key, res.name)?,
        expire_at: parse_optional_date(res.expire_at)?,
        creation_date: require!(res.creation_date).parse()?,
        access_token: secrets.into_token(id, &client_secret),
    })
}

pub(crate) async fn list_access_tokens(
    client: &SecretsManagerClient,
    input: &AccessTokensListRequest,
) -> Result<AccessTokensResponse, SecretsManagerError> {
    let key = client.org_key(OrganizationId::new(input.organization_id))?;

    let res = client
        .client()
        .internal
        .get_api_configurations()
        .api_client
        .service_accounts_api()
        .get_access_tokens(input.machine_account_id)
        .await?;

    Ok(AccessTokensResponse {
        data: res
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|r: AccessTokenResponseModel| {
                Ok(AccessTokenResponse {
                    id: require!(r.id),
                    name: decrypt_name(client, key, r.name)?,
                    scopes: r.scopes.unwrap_or_default(),
                    expire_at: parse_optional_date(r.expire_at)?,
                    creation_date: require!(r.creation_date).parse()?,
                    revision_date: require!(r.revision_date).parse()?,
                })
            })
            .collect::<Result<_, SecretsManagerError>>()?,
    })
}

pub(crate) async fn revoke_access_tokens(
    client: &SecretsManagerClient,
    input: &AccessTokensRevokeRequest,
) -> Result<AccessTokensRevokeResponse, SecretsManagerError> {
    client
        .client()
        .internal
        .get_api_configurations()
        .api_client
        .service_accounts_api()
        .revoke_access_tokens(
            input.machine_account_id,
            Some(RevokeAccessTokensRequest {
                ids: input.ids.clone(),
            }),
        )
        .await?;

    Ok(AccessTokensRevokeResponse {})
}
