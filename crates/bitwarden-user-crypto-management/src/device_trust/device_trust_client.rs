use bitwarden_core::key_management::{
    DeviceTrustSystem, DeviceTrustSystemError, TrustDeviceChoice,
};
use bitwarden_error::bitwarden_error;
use thiserror::Error;

use crate::UserCryptoManagementClient;

#[derive(Clone)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
#[bitwarden_ffi::wasm_object]
/// Sub-client for trusted device encryption.
pub struct DeviceTrustClient {
    pub(crate) client: bitwarden_core::Client,
}

#[derive(Debug, Error)]
#[bitwarden_error(flat)]
/// Errors returned by device trust operations.
pub enum DeviceTrustError {
    /// The state bridge is not registered.
    #[error("The state bridge is not registered")]
    StateUnavailable,
    /// The server request failed.
    #[error("The server request failed")]
    Api,
}

impl From<DeviceTrustSystemError> for DeviceTrustError {
    fn from(e: DeviceTrustSystemError) -> Self {
        match e {
            DeviceTrustSystemError::StateUnavailable => DeviceTrustError::StateUnavailable,
            DeviceTrustSystemError::Api => DeviceTrustError::Api,
        }
    }
}

impl DeviceTrustClient {
    pub(crate) fn new(client: bitwarden_core::Client) -> Self {
        Self { client }
    }
}

#[bitwarden_ffi::wasm_export]
#[cfg_attr(feature = "uniffi", uniffi::export(async_runtime = "tokio"))]
impl DeviceTrustClient {
    /// Records whether to trust this device the next time the vault unlocks.
    pub async fn set_trust_choice(
        &self,
        choice: TrustDeviceChoice,
    ) -> Result<(), DeviceTrustError> {
        Ok(DeviceTrustSystem::with_client(&self.client)
            .set_trust_choice(choice)
            .await?)
    }

    /// Returns the pending choice whether to trust this device, if one was recorded.
    pub async fn trust_choice(&self) -> Result<Option<TrustDeviceChoice>, DeviceTrustError> {
        Ok(DeviceTrustSystem::with_client(&self.client)
            .trust_choice()
            .await?)
    }

    /// Reports lost trust to the server if this device holds a device key.
    ///
    /// Call when the login response carries no trusted device keys.
    pub async fn record_trust_loss(&self) -> Result<(), DeviceTrustError> {
        Ok(DeviceTrustSystem::with_client(&self.client)
            .record_trust_loss()
            .await?)
    }
}

#[bitwarden_ffi::wasm_export]
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl UserCryptoManagementClient {
    /// Returns the device trust sub-client.
    pub fn device_trust(&self) -> DeviceTrustClient {
        DeviceTrustClient::new(self.client.clone())
    }
}
