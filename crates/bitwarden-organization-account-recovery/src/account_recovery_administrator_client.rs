use std::sync::Arc;

use bitwarden_core::{Client, FromClient, client::ApiConfigurations, key_management::KeySlotIds};
use bitwarden_crypto::KeyStore;

/// Client for the account recovery operations that an account recovery administrator runs on the
/// account recovery keys of the organization's members.
#[bitwarden_ffi::wasm_object]
#[derive(FromClient)]
pub struct AccountRecoveryAdministratorClient {
    pub(crate) key_store: KeyStore<KeySlotIds>,
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

/// Extension trait exposing [`AccountRecoveryAdministratorClient`] on [`Client`].
pub trait AccountRecoveryAdministratorClientExt {
    /// Account recovery operations of an organization's administrator.
    fn account_recovery_administrator(&self) -> AccountRecoveryAdministratorClient;
}

impl AccountRecoveryAdministratorClientExt for Client {
    fn account_recovery_administrator(&self) -> AccountRecoveryAdministratorClient {
        AccountRecoveryAdministratorClient::from_client(self)
    }
}
