//! Trusted device encryption (TDE) lets a device unlock without a master password. The device
//! holds a device key in client-managed state. The server holds the device private key, wrapped by
//! the device key, and the user key, encapsulated to the device public key. Both are returned with
//! the login response.

use bitwarden_crypto::{DeviceKey, EncString, SymmetricCryptoKey, UnsignedSharedKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{error, warn};

use crate::Client;

/// Trusted device keys from the login response's user decryption options.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct TrustedDeviceKeys {
    /// Device private key, wrapped by the device key.
    pub encrypted_private_key: EncString,
    /// User key, encapsulated to the device public key.
    pub encrypted_user_key: UnsignedSharedKey,
}

/// Why this device cannot unlock as a trusted device.
#[derive(Debug, Error, PartialEq, Eq)]
pub(crate) enum DeviceUnlockError {
    /// No device key is stored: the device is not trusted.
    #[error("No device key is stored")]
    NotTrusted,
    /// The stored device key does not unwrap the server's keys. The key was removed.
    #[error("The device key does not match the trusted device keys")]
    KeyInvalid,
}

/// Errors returned by [`DeviceTrustSystem::record_trust_loss`].
#[derive(Debug, Error)]
pub enum DeviceTrustSystemError {
    /// The state bridge is not registered.
    #[error("The state bridge is not registered")]
    StateUnavailable,
    /// The server request failed.
    #[error("The server request failed")]
    Api,
}

/// Unlocks with, and reports on, the device key held in client-managed state.
pub struct DeviceTrustSystem<'a> {
    client: &'a Client,
}

impl<'a> DeviceTrustSystem<'a> {
    /// Creates a device trust system for `client`.
    pub fn with_client(client: &'a Client) -> Self {
        Self { client }
    }

    /// Recovers the user key from the stored device key and the server's trusted device keys.
    ///
    /// A device key that does not unwrap the keys is removed, so the device stops offering
    /// trusted device unlock.
    pub(crate) async fn unlock(
        &self,
        keys: TrustedDeviceKeys,
    ) -> Result<SymmetricCryptoKey, DeviceUnlockError> {
        let bridge = self.client.km_state_bridge();
        let device_key = bridge
            .get_device_key()
            .await
            .ok_or(DeviceUnlockError::NotTrusted)?;

        match DeviceKey::from(device_key)
            .decrypt_user_key(keys.encrypted_private_key, keys.encrypted_user_key)
        {
            Ok(user_key) => Ok(user_key),
            Err(e) => {
                warn!("Trusted device keys do not unwrap with the device key, removing it: {e:?}");
                bridge.clear_device_key().await;
                Err(DeviceUnlockError::KeyInvalid)
            }
        }
    }

    /// Reports lost trust to the server if this device holds a device key.
    ///
    /// Called when the login response carries no trusted device keys.
    pub async fn record_trust_loss(&self) -> Result<(), DeviceTrustSystemError> {
        let bridge = self.client.km_state_bridge();
        if !bridge.is_bridge_registered() {
            return Err(DeviceTrustSystemError::StateUnavailable);
        }

        if bridge.get_device_key().await.is_none() {
            return Ok(());
        }

        self.client
            .internal
            .get_api_configurations()
            .api_client
            .devices_api()
            .post_lost_trust()
            .await
            .map_err(|e| {
                error!("Failed to report lost device trust: {e:?}");
                DeviceTrustSystemError::Api
            })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitwarden_api_api::apis::ApiClient;
    use bitwarden_crypto::{SymmetricKeyAlgorithm, TrustDeviceResponse};

    use super::*;
    use crate::{
        client::internal::ApiConfigurations,
        key_management::state_bridge::test_support::InMemoryStateBridge,
    };

    /// Builds a client with a state bridge registered and its API calls served by `api_client`.
    fn client_with_bridge(api_client: ApiClient) -> Client {
        let client = Client::builder()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(api_client)))
            .build();
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        client
    }

    fn no_api_calls() -> ApiClient {
        ApiClient::new_mocked(|mock| {
            mock.devices_api.expect_post_lost_trust().never();
        })
    }

    /// Trusts a device for a fresh user key; returns the user key and the server's trusted device
    /// keys.
    fn trusted_device() -> (SymmetricCryptoKey, TrustDeviceResponse) {
        let user_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let trust = DeviceKey::trust_device(&user_key).unwrap();
        (user_key, trust)
    }

    fn keys(trust: &TrustDeviceResponse) -> TrustedDeviceKeys {
        TrustedDeviceKeys {
            encrypted_private_key: trust.protected_device_private_key.clone(),
            encrypted_user_key: trust.protected_user_key.clone(),
        }
    }

    fn device_key(trust: &TrustDeviceResponse) -> SymmetricCryptoKey {
        SymmetricCryptoKey::try_from(trust.device_key.to_string()).unwrap()
    }

    #[tokio::test]
    async fn unlock_returns_user_key() {
        let client = client_with_bridge(no_api_calls());
        let (user_key, trust) = trusted_device();
        client
            .km_state_bridge()
            .set_device_key(&device_key(&trust))
            .await;

        let unlocked = DeviceTrustSystem::with_client(&client)
            .unlock(keys(&trust))
            .await
            .unwrap();

        assert_eq!(unlocked, user_key);
        assert!(client.km_state_bridge().get_device_key().await.is_some());
    }

    #[tokio::test]
    async fn unlock_without_device_key_is_not_trusted() {
        let client = client_with_bridge(no_api_calls());
        let (_, trust) = trusted_device();

        let result = DeviceTrustSystem::with_client(&client)
            .unlock(keys(&trust))
            .await;

        assert_eq!(result.unwrap_err(), DeviceUnlockError::NotTrusted);
    }

    #[tokio::test]
    async fn unlock_with_wrong_device_key_removes_it() {
        let client = client_with_bridge(no_api_calls());
        let (_, trust) = trusted_device();
        client
            .km_state_bridge()
            .set_device_key(&SymmetricCryptoKey::make(
                SymmetricKeyAlgorithm::Aes256CbcHmac,
            ))
            .await;

        let result = DeviceTrustSystem::with_client(&client)
            .unlock(keys(&trust))
            .await;

        assert_eq!(result.unwrap_err(), DeviceUnlockError::KeyInvalid);
        assert!(client.km_state_bridge().get_device_key().await.is_none());
    }

    #[tokio::test]
    async fn record_trust_loss_reports_when_device_key_stored() {
        let client = client_with_bridge(ApiClient::new_mocked(|mock| {
            mock.devices_api
                .expect_post_lost_trust()
                .once()
                .returning(|| Ok(()));
        }));
        client
            .km_state_bridge()
            .set_device_key(&SymmetricCryptoKey::make(
                SymmetricKeyAlgorithm::Aes256CbcHmac,
            ))
            .await;

        DeviceTrustSystem::with_client(&client)
            .record_trust_loss()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn record_trust_loss_skips_untrusted_device() {
        let client = client_with_bridge(no_api_calls());

        DeviceTrustSystem::with_client(&client)
            .record_trust_loss()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn record_trust_loss_maps_api_failure() {
        let client = client_with_bridge(ApiClient::new_mocked(|mock| {
            mock.devices_api
                .expect_post_lost_trust()
                .once()
                .returning(
                    || Err(serde_json::Error::io(std::io::Error::other("API error")).into()),
                );
        }));
        client
            .km_state_bridge()
            .set_device_key(&SymmetricCryptoKey::make(
                SymmetricKeyAlgorithm::Aes256CbcHmac,
            ))
            .await;

        let result = DeviceTrustSystem::with_client(&client)
            .record_trust_loss()
            .await;

        assert!(matches!(result, Err(DeviceTrustSystemError::Api)));
    }

    #[tokio::test]
    async fn record_trust_loss_requires_bridge() {
        let client = Client::builder()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(no_api_calls())))
            .build();

        let result = DeviceTrustSystem::with_client(&client)
            .record_trust_loss()
            .await;

        assert!(matches!(
            result,
            Err(DeviceTrustSystemError::StateUnavailable)
        ));
    }
}
