#[allow(missing_docs)]
pub mod response;

#[cfg(feature = "internal")]
mod prelogin;
#[cfg(feature = "internal")]
pub use prelogin::*;

#[cfg(any(feature = "internal", feature = "secrets"))]
mod password;
#[cfg(any(feature = "internal", feature = "secrets"))]
pub use password::*;

#[cfg(feature = "internal")]
mod two_factor;
#[cfg(feature = "internal")]
pub use two_factor::*;

#[cfg(feature = "internal")]
mod api_key;
#[cfg(feature = "internal")]
pub use api_key::*;

#[cfg(feature = "internal")]
mod auth_request;
#[cfg(feature = "internal")]
pub use auth_request::*;

#[cfg(feature = "secrets")]
mod access_token;
#[cfg(feature = "secrets")]
pub use access_token::*;

#[cfg(feature = "secrets")]
mod oidc;
#[cfg(feature = "secrets")]
pub use oidc::complete_oidc_login;
#[cfg(feature = "secrets")]
pub mod oidc_token_source;

#[allow(missing_docs)]
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error(transparent)]
    Api(#[from] crate::ApiError),
    #[error(transparent)]
    Crypto(#[from] bitwarden_crypto::CryptoError),
    #[error(transparent)]
    Serde(#[from] serde_json::Error),

    #[error(transparent)]
    MissingField(#[from] crate::MissingFieldError),

    #[error(transparent)]
    JwtTokenParse(#[from] super::JwtTokenParseError),
    #[error("JWT token is missing email")]
    JwtTokenMissingEmail,

    #[cfg(feature = "internal")]
    #[error(transparent)]
    Prelogin(#[from] PreloginError),
    #[error(transparent)]
    EncryptionSettings(#[from] crate::client::encryption_settings::EncryptionSettingsError),
    #[error(transparent)]
    AccessTokenInvalid(#[from] super::AccessTokenInvalidError),
    #[error(transparent)]
    NotAuthenticated(#[from] super::NotAuthenticatedError),
    #[cfg(feature = "secrets")]
    #[error(transparent)]
    StateFile(#[from] crate::secrets_manager::state::StateFileError),
    #[error("Error parsing Identity response: {0}")]
    IdentityFail(crate::auth::api::response::IdentityTokenFailResponse),

    #[cfg(feature = "secrets")]
    #[error(transparent)]
    OidcTokenSource(#[from] oidc_token_source::OidcTokenSourceError),
    #[error("OIDC token exchange failed: {0}")]
    OidcExchange(String),
    #[error("The encrypted payload could not be opened")]
    InvalidEncryptedPayload,

    #[error("The state file could not be read")]
    InvalidStateFile,
    #[error("Invalid organization id")]
    InvalidOrganizationId,

    #[error("The response received was invalid and could not be processed")]
    InvalidResponse,

    #[error("Auth request was not approved")]
    AuthRequestNotApproved,

    #[error("Failed to authenticate")]
    AuthenticationFailed,

    #[cfg(feature = "internal")]
    #[error(transparent)]
    MasterPassword(#[from] crate::key_management::MasterPasswordError),
}
