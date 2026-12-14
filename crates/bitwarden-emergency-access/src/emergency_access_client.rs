use std::sync::Arc;

use bitwarden_core::{
    Client, FromClient,
    client::{ApiConfigurations, FromClientPart},
    key_management::KeySlotIds,
};
use bitwarden_crypto::KeyStore;
use bitwarden_crypto_identity::CryptoIdentityClient;

/// Client for emergency access operations, performed as the grantor or the grantee.
#[bitwarden_ffi::wasm_object]
pub struct EmergencyAccessClient {
    pub(crate) api_configurations: Arc<ApiConfigurations>,
    pub(crate) key_store: KeyStore<KeySlotIds>,
    pub(crate) crypto_identity: CryptoIdentityClient,
}

impl FromClient for EmergencyAccessClient {
    fn from_client(client: &Client) -> Self {
        Self {
            api_configurations: client.get_part(),
            key_store: client.get_part(),
            crypto_identity: CryptoIdentityClient::from_client(client),
        }
    }
}

/// Extension trait that exposes [`EmergencyAccessClient`] on [`Client`].
pub trait EmergencyAccessClientExt {
    /// Returns an [`EmergencyAccessClient`].
    fn emergency_access(&self) -> EmergencyAccessClient;
}

impl EmergencyAccessClientExt for Client {
    fn emergency_access(&self) -> EmergencyAccessClient {
        EmergencyAccessClient::from_client(self)
    }
}
