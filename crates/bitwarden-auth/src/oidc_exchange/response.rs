use std::fmt;

use bitwarden_sensitive_value::SensitiveString;
use serde::Deserialize;

/// Response of a successful token exchange.
#[derive(Deserialize)]
pub struct OidcExchangeResponse {
    /// Access token for the service account.
    pub access_token: SensitiveString,
    /// Lifetime of the access token in seconds.
    pub expires_in: u64,
    /// Token type, e.g. `Bearer`.
    pub token_type: String,
    /// Granted scope.
    pub scope: String,
    /// Encrypted payload holding the organization key material.
    pub encrypted_payload: SensitiveString,
    /// Informational only. Clients must not require it.
    #[serde(default)]
    pub issued_token_type: Option<String>,
}

impl fmt::Debug for OidcExchangeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcExchangeResponse")
            .field("expires_in", &self.expires_in)
            .field("token_type", &self.token_type)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}
