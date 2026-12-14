//! Trusted device encryption (TDE) lets a device unlock without a master password. The device
//! holds a device key in client-managed state. The server holds the device private key, wrapped by
//! the device key, and the user key, encapsulated to the device public key. Both are returned with
//! the login response.

use bitwarden_api_api::models::DeviceKeysRequestModel;
use bitwarden_crypto::{DeviceKey, EncString, SymmetricCryptoKey, UnsignedSharedKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{error, warn};

use crate::{Client, key_management::SymmetricKeySlotId};

/// The user's choice whether to trust this device the next time the vault unlocks.
#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[bitwarden_ffi::wasm_record]
pub enum TrustDeviceChoice {
    /// Trust the device on the next unlock.
    Trust,
    /// Do not trust the device.
    DontTrust,
}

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

/// Why trusting this device failed.
#[derive(Debug, Error)]
enum TrustDeviceError {
    #[error("The client has no device identifier")]
    MissingDeviceIdentifier,
    #[error(transparent)]
    Crypto(#[from] bitwarden_crypto::CryptoError),
    #[error("The server request failed: {0}")]
    Api(#[from] bitwarden_api_api::apis::Error),
}

/// Errors returned by [`DeviceTrustSystem`].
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

    /// Records whether to trust this device the next time the vault unlocks.
    pub async fn set_trust_choice(
        &self,
        choice: TrustDeviceChoice,
    ) -> Result<(), DeviceTrustSystemError> {
        let bridge = self.client.km_state_bridge();
        if !bridge.is_bridge_registered() {
            return Err(DeviceTrustSystemError::StateUnavailable);
        }

        bridge.set_trust_device_choice(&choice).await;
        Ok(())
    }

    /// Returns the pending choice whether to trust this device, if one was recorded.
    pub async fn trust_choice(&self) -> Result<Option<TrustDeviceChoice>, DeviceTrustSystemError> {
        let bridge = self.client.km_state_bridge();
        if !bridge.is_bridge_registered() {
            return Err(DeviceTrustSystemError::StateUnavailable);
        }

        Ok(bridge.get_trust_device_choice().await)
    }

    /// Trusts this device if the user chose to, then clears the choice. Runs after every unlock.
    ///
    /// A failure is logged and leaves the choice in place, so the next unlock retries. It does not
    /// fail the unlock.
    pub(crate) async fn trust_device_if_required(&self) {
        let bridge = self.client.km_state_bridge();
        if !bridge.is_bridge_registered() {
            return;
        }

        if bridge.get_trust_device_choice().await != Some(TrustDeviceChoice::Trust) {
            return;
        }

        if let Err(e) = self.trust_device().await {
            warn!("Failed to trust the device: {e}");
            return;
        }

        bridge.clear_trust_device_choice().await;
    }

    /// Creates device keys for the unlocked user key, registers them with the server, and stores
    /// the device key.
    async fn trust_device(&self) -> Result<(), TrustDeviceError> {
        let device_identifier = self
            .client
            .internal
            .device_identifier
            .as_deref()
            .ok_or(TrustDeviceError::MissingDeviceIdentifier)?;

        let trust = {
            let key_store = self.client.internal.get_key_store();
            let ctx = key_store.context();
            // FIXME: [PM-18099] Once DeviceKey deals with KeySlotIds, this should be updated
            #[allow(deprecated)]
            let user_key = ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)?;
            DeviceKey::trust_device(user_key)?
        };

        self.client
            .internal
            .get_api_configurations()
            .api_client
            .devices_api()
            .put_keys(
                device_identifier,
                Some(DeviceKeysRequestModel {
                    encrypted_user_key: trust.protected_user_key.to_string(),
                    encrypted_public_key: trust.protected_device_public_key.to_string(),
                    encrypted_private_key: trust.protected_device_private_key.to_string(),
                }),
            )
            .await?;

        let device_key = SymmetricCryptoKey::try_from(trust.device_key.to_string())?;
        self.client
            .km_state_bridge()
            .set_device_key(&device_key)
            .await;
        Ok(())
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
        ClientSettings, client::internal::ApiConfigurations,
        key_management::state_bridge::test_support::InMemoryStateBridge,
    };

    const DEVICE_IDENTIFIER: &str = "test-device";

    /// Unlocks `client` with a fresh user key and returns it.
    fn unlock(client: &Client) -> SymmetricCryptoKey {
        let user_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let key_store = client.internal.get_key_store();
        let mut ctx = key_store.context_mut();
        let id = ctx.add_local_symmetric_key(user_key.clone());
        ctx.persist_symmetric_key(id, SymmetricKeySlotId::User)
            .unwrap();
        user_key
    }

    /// No lost-trust report and no device trust.
    fn no_device_calls() -> ApiClient {
        ApiClient::new_mocked(|mock| {
            mock.devices_api.expect_post_lost_trust().never();
            mock.devices_api.expect_put_keys().never();
        })
    }

    /// Builds a client with a state bridge registered and its API calls served by `api_client`.
    fn client_with_bridge(api_client: ApiClient) -> Client {
        let client = Client::builder()
            .with_settings(ClientSettings {
                device_identifier: Some(DEVICE_IDENTIFIER.to_owned()),
                ..ClientSettings::default()
            })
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

    #[tokio::test]
    async fn trust_device_if_required_trusts_on_choice() {
        let posted = Arc::new(std::sync::Mutex::new(None));
        let captured = posted.clone();
        let client = client_with_bridge(ApiClient::new_mocked(move |mock| {
            mock.devices_api
                .expect_put_keys()
                .once()
                .withf(|identifier, _| identifier == DEVICE_IDENTIFIER)
                .returning(move |_, request| {
                    *captured.lock().unwrap() = request;
                    Ok(Default::default())
                });
        }));
        let user_key = unlock(&client);
        let system = DeviceTrustSystem::with_client(&client);
        system
            .set_trust_choice(TrustDeviceChoice::Trust)
            .await
            .unwrap();

        system.trust_device_if_required().await;

        let request = posted.lock().unwrap().take().unwrap();
        let device_key = client.km_state_bridge().get_device_key().await.unwrap();
        let unwrapped = DeviceKey::from(device_key)
            .decrypt_user_key(
                request.encrypted_private_key.parse().unwrap(),
                request.encrypted_user_key.parse().unwrap(),
            )
            .unwrap();
        assert_eq!(unwrapped, user_key);
        assert_eq!(system.trust_choice().await.unwrap(), None);
    }

    #[tokio::test]
    async fn trust_device_if_required_skips_without_trust_choice() {
        for choice in [None, Some(TrustDeviceChoice::DontTrust)] {
            let client = client_with_bridge(no_device_calls());
            unlock(&client);
            let system = DeviceTrustSystem::with_client(&client);
            if let Some(choice) = choice {
                system.set_trust_choice(choice).await.unwrap();
            }

            system.trust_device_if_required().await;

            assert!(client.km_state_bridge().get_device_key().await.is_none());
            assert_eq!(system.trust_choice().await.unwrap(), choice);
        }
    }

    #[tokio::test]
    async fn trust_device_if_required_keeps_choice_on_api_failure() {
        let client = client_with_bridge(ApiClient::new_mocked(|mock| {
            mock.devices_api.expect_put_keys().once().returning(|_, _| {
                Err(serde_json::Error::io(std::io::Error::other("API error")).into())
            });
        }));
        unlock(&client);
        let system = DeviceTrustSystem::with_client(&client);
        system
            .set_trust_choice(TrustDeviceChoice::Trust)
            .await
            .unwrap();

        system.trust_device_if_required().await;

        assert!(client.km_state_bridge().get_device_key().await.is_none());
        assert_eq!(
            system.trust_choice().await.unwrap(),
            Some(TrustDeviceChoice::Trust)
        );
    }

    #[tokio::test]
    async fn trust_choice_requires_bridge() {
        let client = Client::builder()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(
                no_device_calls(),
            )))
            .build();
        let system = DeviceTrustSystem::with_client(&client);

        assert!(matches!(
            system.set_trust_choice(TrustDeviceChoice::Trust).await,
            Err(DeviceTrustSystemError::StateUnavailable)
        ));
        assert!(matches!(
            system.trust_choice().await,
            Err(DeviceTrustSystemError::StateUnavailable)
        ));
    }
}
