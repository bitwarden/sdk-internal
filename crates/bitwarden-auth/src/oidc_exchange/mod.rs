//! Client for the OIDC token-exchange grant.
//!
//! A decrypt-only key authenticates as a confidential client (client id is the bare `<apiKeyId>`) and
//! exchanges a workload identity token (the subject token) for a short-lived access token plus
//! the encrypted payload that holds the organization key material.
mod client;
mod error;
mod response;

#[allow(unused_imports)] // consumed by the login flow added later in the stack
pub(crate) use client::exchange_at;
pub use client::{OidcExchangeClient, OidcExchangeRequest};
pub use error::OidcExchangeError;
pub use response::OidcExchangeResponse;
