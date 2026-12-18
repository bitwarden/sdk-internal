#![doc = include_str!("../README.md")]

bitwarden_commercial_marker::commercial_crate!();

pub mod client;
#[cfg(feature = "member")]
mod client_management;
mod client_projects;
mod client_secrets;
mod error;
#[cfg(feature = "member")]
pub mod machine_accounts;
#[allow(missing_docs)]
pub mod projects;
#[allow(missing_docs)]
pub mod secrets;

pub use bitwarden_core::{
    DeviceType,
    auth::{
        AccessToken,
        login::{AccessTokenLoginRequest, AccessTokenLoginResponse},
    },
};
pub use client::{ClientSettings, SecretsManagerClient};
#[cfg(feature = "member")]
pub use client_management::MachineAccountsClient;
pub use client_projects::ProjectsClient;
pub use client_secrets::SecretsClient;
