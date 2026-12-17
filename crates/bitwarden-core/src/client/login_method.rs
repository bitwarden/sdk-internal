#[cfg(feature = "secrets")]
use std::path::PathBuf;

use bitwarden_crypto::Kdf;
use serde::{Deserialize, Serialize};

#[cfg(feature = "secrets")]
use std::sync::Arc;

#[cfg(feature = "secrets")]
use crate::{
    OrganizationId,
    auth::{AccessToken, login::oidc_token_source::OidcTokenSource},
};

#[derive(Debug)]
pub enum LoginMethod {
    #[allow(dead_code)]
    User(UserLoginMethod),
    // TODO: Organizations supports api key
    // Organization(OrganizationLoginMethod),
    #[cfg(feature = "secrets")]
    ServiceAccount(ServiceAccountLoginMethod),
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum UserLoginMethod {
    Username {
        client_id: String,
        email: String,
        kdf: Kdf,
    },
    ApiKey {
        client_id: String,
        client_secret: String,

        email: String,
        kdf: Kdf,
    },
}

#[cfg(feature = "secrets")]
#[derive(Debug)]
pub enum ServiceAccountLoginMethod {
    AccessToken {
        access_token: AccessToken,
        organization_id: OrganizationId,
        state_file: Option<PathBuf>,
    },
    /// Workload identity login. Tokens are only ever kept in memory; there is no state file.
    Oidc {
        /// The decrypt-only key. Its client secret authenticates the confidential client.
        decrypt_key: Arc<bitwarden_access_token::AccessToken>,
        /// Re-read on every renewal so rotated workload tokens are picked up.
        token_source: Arc<dyn OidcTokenSource>,
        organization_id: OrganizationId,
    },
}
