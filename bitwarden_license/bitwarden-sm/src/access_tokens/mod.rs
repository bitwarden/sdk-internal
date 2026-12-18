//! Machine account access tokens.

use std::sync::Arc;

use bitwarden_core::{
    FromClient,
    client::ApiConfigurations,
    key_management::{KeySlotIds, SymmetricKeySlotId},
    require,
};
use bitwarden_crypto::{Decryptable, EncString, KeyStore};
use chrono::{DateTime, Utc};

use crate::{SecretsManagerClient, error::SecretsManagerError};

mod create;
mod list;
mod revoke;

pub use create::{AccessTokenCreateRequest, AccessTokenCreateResponse};
pub use list::{AccessTokenResponse, AccessTokensListRequest, AccessTokensResponse};
pub use revoke::{AccessTokensRevokeRequest, AccessTokensRevokeResponse};

/// Mints, lists and revokes machine account access tokens.
#[derive(FromClient)]
pub struct AccessTokensClient {
    pub(crate) key_store: KeyStore<KeySlotIds>,
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

impl SecretsManagerClient {
    /// Get access to the Access Tokens API
    pub fn access_tokens(&self) -> AccessTokensClient {
        AccessTokensClient::from_client(self.client())
    }
}

fn parse_optional_date(
    value: Option<String>,
) -> Result<Option<DateTime<Utc>>, SecretsManagerError> {
    Ok(value.map(|v| v.parse()).transpose()?)
}

fn decrypt_name(
    key_store: &KeyStore<KeySlotIds>,
    key: SymmetricKeySlotId,
    name: Option<String>,
) -> Result<String, SecretsManagerError> {
    let mut ctx = key_store.context();
    Ok(require!(name)
        .parse::<EncString>()?
        .decrypt(&mut ctx, key)?)
}
