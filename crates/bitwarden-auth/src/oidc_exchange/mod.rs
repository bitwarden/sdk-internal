//! Client for the OIDC token-exchange grant.
//!
//! A decrypt-only key authenticates as a confidential client (client id is the bare `<apiKeyId>`)
//! and exchanges a workload identity token (the subject token) for a short-lived access token plus
//! the encrypted payload that holds the organization key material.
//!
//! The exchange is also used by the OIDC login (`LoginClient::login_oidc`, with the `secrets`
//! feature) and by token renewal.
mod client;
mod error;
mod response;

pub(crate) use client::exchange_at;
pub use client::{OidcExchangeClient, OidcExchangeRequest};
#[cfg(feature = "secrets")]
mod login;
pub use error::OidcExchangeError;
#[cfg(feature = "secrets")]
pub use login::{OidcLoginError, OidcLoginRequest};
pub use response::OidcExchangeResponse;
