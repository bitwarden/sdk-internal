use std::sync::Arc;

use bitwarden_core::{FromClient, client::ApiConfigurations, key_management::KeySlotIds};
use bitwarden_crypto::KeyStore;

use crate::SecretsManagerClient;

/// Manages machine accounts.
#[derive(FromClient)]
pub struct MachineAccountsClient {
    pub(crate) key_store: KeyStore<KeySlotIds>,
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

impl SecretsManagerClient {
    /// Get access to the Machine Accounts API
    pub fn machine_accounts(&self) -> MachineAccountsClient {
        MachineAccountsClient::from_client(self.client())
    }
}
