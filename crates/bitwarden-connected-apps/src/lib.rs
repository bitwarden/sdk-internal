#![doc = include_str!("../README.md")]

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();
#[cfg(feature = "uniffi")]
mod uniffi_support;

mod connected_app;
pub use connected_app::{
    AgentAccessData, ConnectedApp, ConnectedAppParseError, ConnectedAppType, ConnectedAppView,
};
mod connected_app_sync_handler;
pub use connected_app_sync_handler::{
    ConnectedAppSyncError, ConnectedAppSyncHandler, ConnectedAppSyncHandlerClient,
    ConnectedAppSyncHandlerClientExt,
};
mod connected_apps_client;
pub use connected_apps_client::{
    ConnectedAppCryptoError, ConnectedAppsClient, ConnectedAppsClientExt,
};
mod crud;
pub use crud::{ConnectedAppCreateRequest, ConnectedAppCreateResult, ConnectedAppsError};
mod secrets;
pub use secrets::{SealedConnectedAppSecretsError, rewrap_sealed_secret};
