#![doc = include_str!("../README.md")]

bitwarden_commercial_marker::commercial_crate!();

pub mod client;
mod client_projects;
mod client_secrets;
mod error;
#[allow(missing_docs)]
pub mod projects;
#[allow(missing_docs)]
pub mod secrets;

pub use bitwarden_auth::oidc_exchange::{OidcLoginError, OidcLoginRequest};
pub use bitwarden_core::{
    DeviceType,
    auth::{
        AccessToken,
        login::{
            AccessTokenLoginRequest, AccessTokenLoginResponse,
            oidc_token_source::{FileOidcTokenSource, OidcTokenSource, OidcTokenSourceError},
        },
    },
};
pub use client::{ClientSettings, SecretsManagerClient};
pub use client_projects::ProjectsClient;
pub use client_secrets::SecretsClient;
