//! Replaces the RSA key pair of this trusted device with a composite ML-KEM key pair.
//!
//! The device key, which protects the private key, exists only on the device. Each device
//! therefore migrates its own trusted device encryption (TDE) enrollment. The migration keeps the
//! device key, so it changes the enrollment on the server and leaves the state of the device as it
//! is. A client can hold a copy of the previous enrollment. The device key and the user key stay
//! the same, so that copy still unlocks the account.

use std::sync::Arc;

use bitwarden_api_api::models::{DeviceKeysRequestModel, DeviceResponseModel};
use bitwarden_core::{
    ApiError, Client, FlagsClient, FromClient, MissingFieldError,
    client::ApiConfigurations,
    key_management::{KeySlotIds, SymmetricKeySlotId, state_bridge::StateBridgeClient},
    require,
};
use bitwarden_crypto::{
    CryptoError, Decryptable, EncString, KeyStore, PrimitiveEncryptable, PublicKey,
    PublicKeyEncryptionAlgorithm, SymmetricCryptoKey, UnsignedSharedKey,
    UnsignedSharedKeyNamespace,
};
use bitwarden_sensitive_value::MasterPassword;
use thiserror::Error;
use tracing::{info, warn};

use crate::migration::{EncryptedMigration, MigrationNeed};

pub(crate) struct TrustedDevicePostQuantumMigration {
    flags: FlagsClient,
    state_bridge: StateBridgeClient,
    key_store: KeyStore<KeySlotIds>,
    api_configurations: Arc<ApiConfigurations>,
    device_identifier: Option<String>,
}

impl FromClient for TrustedDevicePostQuantumMigration {
    fn from_client(client: &Client) -> Self {
        Self {
            flags: client.flags(),
            state_bridge: client.km_state_bridge(),
            key_store: client.internal.get_key_store().clone(),
            api_configurations: client.internal.get_api_configurations(),
            device_identifier: client.internal.get_device_identifier().map(str::to_string),
        }
    }
}

#[derive(Debug, Error)]
enum TrustedDeviceMigrationError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    #[error("The enrollment on the server could not be parsed: {0}")]
    InvalidEnrollment(CryptoError),
    #[error("The enrollment on the server does not belong to the current user key")]
    UserKeyMismatch,
    #[error("The new device key pair could not be created: {0}")]
    MakeKeys(CryptoError),
}

impl EncryptedMigration for TrustedDevicePostQuantumMigration {
    const NAME: &'static str = "trusted_device_post_quantum";

    // `run` checks the enrollment on the server.
    async fn needs_migration(&self) -> MigrationNeed {
        if self.flags.get().await.post_quantum_migrate_existing_users
            && self.device_identifier.is_some()
            && self.device_key().await.is_some()
        {
            MigrationNeed::Needed
        } else {
            MigrationNeed::NotNeeded
        }
    }

    async fn run(&self, _master_password: Option<&MasterPassword>) {
        let (Some(device_identifier), Some(device_key)) =
            (&self.device_identifier, self.device_key().await)
        else {
            return;
        };

        match self.migrate(device_identifier, device_key).await {
            Ok(true) => info!("Replaced the RSA key pair of the trusted device"),
            Ok(false) => {}
            Err(e) => warn!("Failed to replace the RSA key pair of the trusted device: {e}"),
        }
    }
}

impl TrustedDevicePostQuantumMigration {
    async fn device_key(&self) -> Option<SymmetricCryptoKey> {
        if !self.state_bridge.is_bridge_registered() {
            return None;
        }
        self.state_bridge.get_device_key().await
    }

    /// Returns whether the device had an RSA key pair that was replaced.
    async fn migrate(
        &self,
        device_identifier: &str,
        device_key: SymmetricCryptoKey,
    ) -> Result<bool, TrustedDeviceMigrationError> {
        let devices_api = self.api_configurations.api_client.devices_api();

        let device = devices_api.get_by_identifier(device_identifier).await?;
        if device.is_trusted != Some(true) || has_ml_kem_key_pair(&device)? {
            return Ok(false);
        }

        let encrypted_public_key = require!(device.encrypted_public_key)
            .parse()
            .map_err(TrustedDeviceMigrationError::InvalidEnrollment)?;
        let device_keys = self.make_device_keys(device_key, &encrypted_public_key)?;

        devices_api
            .put_keys(device_identifier, Some(device_keys))
            .await?;
        Ok(true)
    }

    /// Makes a composite ML-KEM key pair for the device, protected by the existing `device_key`.
    fn make_device_keys(
        &self,
        device_key: SymmetricCryptoKey,
        current_encrypted_public_key: &EncString,
    ) -> Result<DeviceKeysRequestModel, TrustedDeviceMigrationError> {
        let mut ctx = self.key_store.context_mut();

        // After a user key rotation on another device, this device can still hold the previous user
        // key. The server accepts an enrollment for any user key, so an enrollment for the previous
        // user key would replace the valid one.
        let _current_public_key: PublicKey = current_encrypted_public_key
            .decrypt(&mut ctx, SymmetricKeySlotId::User)
            .map_err(|_| TrustedDeviceMigrationError::UserKeyMismatch)?;

        let device_key = ctx.add_local_symmetric_key(device_key);
        let private_key = ctx.make_private_key(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);
        let public_key = ctx
            .get_public_key(private_key)
            .map_err(TrustedDeviceMigrationError::MakeKeys)?;

        let encrypted_user_key = UnsignedSharedKey::encapsulate(
            SymmetricKeySlotId::User,
            &public_key,
            UnsignedSharedKeyNamespace::TrustedDeviceEncryption,
            &ctx,
        )
        .map_err(TrustedDeviceMigrationError::MakeKeys)?;
        let encrypted_public_key = public_key
            .encrypt(&mut ctx, SymmetricKeySlotId::User)
            .map_err(TrustedDeviceMigrationError::MakeKeys)?;
        let encrypted_private_key = ctx
            .wrap_private_key(device_key, private_key)
            .map_err(TrustedDeviceMigrationError::MakeKeys)?;

        Ok(DeviceKeysRequestModel::new(
            encrypted_user_key.to_string(),
            encrypted_public_key.to_string(),
            encrypted_private_key.to_string(),
        ))
    }
}

/// Whether the user key of the trusted device is encapsulated to a composite ML-KEM key.
fn has_ml_kem_key_pair(device: &DeviceResponseModel) -> Result<bool, TrustedDeviceMigrationError> {
    let encrypted_user_key: UnsignedSharedKey = require!(&device.encrypted_user_key)
        .parse()
        .map_err(TrustedDeviceMigrationError::InvalidEnrollment)?;
    Ok(matches!(
        encrypted_user_key,
        UnsignedSharedKey::CoseEncrypt { .. }
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use bitwarden_api_api::apis::{ApiClient, ApiClientMock};
    use bitwarden_core::{
        ClientBuilder, ClientSettings,
        key_management::state_bridge::test_support::InMemoryStateBridge,
    };
    use bitwarden_crypto::{DeviceKey, SymmetricKeyAlgorithm, TrustDeviceResponse};

    use super::*;

    const DEVICE_IDENTIFIER: &str = "8a2f4c0e-6f0b-4a3c-9d6e-0d5a3c1b7e42";
    const FLAG: &str = "post-quantum-migrate-existing-users";

    struct TestAccount {
        user_key: SymmetricCryptoKey,
        enrollment: TrustDeviceResponse,
    }

    impl TestAccount {
        /// An account whose device is enrolled with an RSA key pair.
        fn new(user_key_algorithm: SymmetricKeyAlgorithm) -> Self {
            let user_key = SymmetricCryptoKey::make(user_key_algorithm);
            let enrollment = DeviceKey::trust_device(&user_key).expect("the user key is valid");
            Self {
                user_key,
                enrollment,
            }
        }

        fn device_key(&self) -> SymmetricCryptoKey {
            SymmetricCryptoKey::try_from(self.enrollment.device_key.to_string())
                .expect("the device key is valid")
        }

        fn device_response(&self) -> DeviceResponseModel {
            DeviceResponseModel {
                identifier: Some(DEVICE_IDENTIFIER.to_string()),
                is_trusted: Some(true),
                encrypted_user_key: Some(self.enrollment.protected_user_key.to_string()),
                encrypted_public_key: Some(self.enrollment.protected_device_public_key.to_string()),
                ..DeviceResponseModel::new()
            }
        }

        /// The unlocked client of the enrolled device, with the feature flag on.
        async fn client(&self, configure: impl FnOnce(&mut ApiClientMock)) -> Client {
            let client = client_without_device_key(Some(DEVICE_IDENTIFIER), configure).await;
            #[expect(deprecated)]
            client
                .internal
                .get_key_store()
                .context_mut()
                .set_symmetric_key(SymmetricKeySlotId::User, self.user_key.clone())
                .expect("the context is mutable");
            client
                .km_state_bridge()
                .set_device_key(&self.device_key())
                .await;
            client
        }
    }

    async fn client_without_device_key(
        device_identifier: Option<&str>,
        configure: impl FnOnce(&mut ApiClientMock),
    ) -> Client {
        let client = ClientBuilder::new()
            .with_settings(ClientSettings {
                device_identifier: device_identifier.map(str::to_string),
                ..ClientSettings::default()
            })
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(configure),
            )))
            .build();
        client.flags().load([(FLAG.to_string(), true)].into()).await;
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        client
    }

    fn expect_get_device(mock: &mut ApiClientMock, response: DeviceResponseModel) {
        mock.devices_api
            .expect_get_by_identifier()
            .withf(|identifier| identifier == DEVICE_IDENTIFIER)
            .returning(move |_| Ok(response.clone()))
            .once();
    }

    fn api_error() -> ApiError {
        bitwarden_api_api::apis::Error::Io(std::io::Error::other("connection reset"))
    }

    async fn needs_migration(client: &Client) -> MigrationNeed {
        TrustedDevicePostQuantumMigration::from_client(client)
            .needs_migration()
            .await
    }

    async fn migrate(
        client: &Client,
        account: &TestAccount,
    ) -> Result<bool, TrustedDeviceMigrationError> {
        TrustedDevicePostQuantumMigration::from_client(client)
            .migrate(DEVICE_IDENTIFIER, account.device_key())
            .await
    }

    #[tokio::test]
    async fn test_needs_migration_with_flag_and_device_key_is_needed() {
        let client = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac)
            .client(|_| {})
            .await;

        assert_eq!(needs_migration(&client).await, MigrationNeed::Needed);
    }

    #[tokio::test]
    async fn test_needs_migration_without_flag_is_not_needed() {
        let client = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac)
            .client(|_| {})
            .await;
        client
            .flags()
            .load([(FLAG.to_string(), false)].into())
            .await;

        assert_eq!(needs_migration(&client).await, MigrationNeed::NotNeeded);
    }

    #[tokio::test]
    async fn test_needs_migration_without_device_key_is_not_needed() {
        let client = client_without_device_key(Some(DEVICE_IDENTIFIER), |_| {}).await;

        assert_eq!(needs_migration(&client).await, MigrationNeed::NotNeeded);
    }

    #[tokio::test]
    async fn test_needs_migration_without_device_identifier_is_not_needed() {
        let account = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let client = client_without_device_key(None, |_| {}).await;
        client
            .km_state_bridge()
            .set_device_key(&account.device_key())
            .await;

        assert_eq!(needs_migration(&client).await, MigrationNeed::NotNeeded);
    }

    #[tokio::test]
    async fn test_needs_migration_without_state_bridge_is_not_needed() {
        let client = ClientBuilder::new()
            .with_settings(ClientSettings {
                device_identifier: Some(DEVICE_IDENTIFIER.to_string()),
                ..ClientSettings::default()
            })
            .build();
        client.flags().load([(FLAG.to_string(), true)].into()).await;

        assert_eq!(needs_migration(&client).await, MigrationNeed::NotNeeded);
    }

    async fn assert_rsa_enrollment_is_replaced(user_key_algorithm: SymmetricKeyAlgorithm) {
        let account = TestAccount::new(user_key_algorithm);
        let request = Arc::new(Mutex::new(None));
        let sent_request = Arc::clone(&request);
        let client = account
            .client(|mock| {
                expect_get_device(mock, account.device_response());
                mock.devices_api
                    .expect_put_keys()
                    .withf(|identifier, _| identifier == DEVICE_IDENTIFIER)
                    .returning(move |_, keys| {
                        *sent_request.lock().expect("Mutex is not poisoned") = keys;
                        Ok(DeviceResponseModel::new())
                    })
                    .once();
            })
            .await;

        TrustedDevicePostQuantumMigration::from_client(&client)
            .run(None)
            .await;

        let request = request
            .lock()
            .expect("Mutex is not poisoned")
            .take()
            .expect("the migration sends the new keys");
        let encrypted_user_key: UnsignedSharedKey = request.encrypted_user_key.parse().unwrap();
        assert!(matches!(
            encrypted_user_key,
            UnsignedSharedKey::CoseEncrypt { .. }
        ));

        // The device key that the device already holds unlocks the new enrollment
        let device_key = DeviceKey::try_from(account.enrollment.device_key.to_string()).unwrap();
        let encrypted_private_key: EncString = request.encrypted_private_key.parse().unwrap();
        assert_eq!(
            device_key
                .decrypt_user_key(encrypted_private_key.clone(), encrypted_user_key)
                .unwrap(),
            account.user_key
        );
        assert_eq!(
            client.km_state_bridge().get_device_key().await,
            Some(account.device_key())
        );

        // A user key rotation reads the public key with the user key
        let mut ctx = client.internal.get_key_store().context_mut();
        let encrypted_public_key: EncString = request.encrypted_public_key.parse().unwrap();
        let public_key: PublicKey = encrypted_public_key
            .decrypt(&mut ctx, SymmetricKeySlotId::User)
            .unwrap();
        let device_key = ctx.add_local_symmetric_key(account.device_key());
        let private_key = ctx
            .unwrap_private_key(device_key, &encrypted_private_key)
            .unwrap();
        assert_eq!(public_key, ctx.get_public_key(private_key).unwrap());
    }

    #[tokio::test]
    async fn test_rsa_enrollment_of_v1_user_key_is_replaced() {
        assert_rsa_enrollment_is_replaced(SymmetricKeyAlgorithm::Aes256CbcHmac).await;
    }

    #[tokio::test]
    async fn test_rsa_enrollment_of_v2_user_key_is_replaced() {
        assert_rsa_enrollment_is_replaced(SymmetricKeyAlgorithm::XAes256Gcm).await;
    }

    /// The API mock fails any request that the test does not expect, here `put_keys`.
    #[tokio::test]
    async fn test_post_quantum_enrollment_is_kept() {
        let account = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let unlocked = account.client(|_| {}).await;
        let migrated = TrustedDevicePostQuantumMigration::from_client(&unlocked)
            .make_device_keys(
                account.device_key(),
                &account.enrollment.protected_device_public_key,
            )
            .unwrap();
        let client = account
            .client(|mock| {
                expect_get_device(
                    mock,
                    DeviceResponseModel {
                        encrypted_user_key: Some(migrated.encrypted_user_key),
                        encrypted_public_key: Some(migrated.encrypted_public_key),
                        ..account.device_response()
                    },
                )
            })
            .await;

        assert!(matches!(migrate(&client, &account).await, Ok(false)));
    }

    #[tokio::test]
    async fn test_untrusted_device_is_not_enrolled_again() {
        let account = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let client = account
            .client(|mock| {
                expect_get_device(
                    mock,
                    DeviceResponseModel {
                        is_trusted: Some(false),
                        encrypted_user_key: None,
                        encrypted_public_key: None,
                        ..account.device_response()
                    },
                )
            })
            .await;

        assert!(matches!(migrate(&client, &account).await, Ok(false)));
    }

    #[tokio::test]
    async fn test_enrollment_of_another_user_key_is_kept() {
        let account = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let rotated = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let client = account
            .client(|mock| expect_get_device(mock, rotated.device_response()))
            .await;

        assert!(matches!(
            migrate(&client, &account).await,
            Err(TrustedDeviceMigrationError::UserKeyMismatch)
        ));
    }

    #[tokio::test]
    async fn test_failed_device_request_changes_nothing() {
        let account = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let client = account
            .client(|mock| {
                mock.devices_api
                    .expect_get_by_identifier()
                    .returning(|_| Err(api_error()))
                    .once();
            })
            .await;

        assert!(matches!(
            migrate(&client, &account).await,
            Err(TrustedDeviceMigrationError::Api(ApiError::Io(_)))
        ));
    }

    #[tokio::test]
    async fn test_rejected_keys_return_the_api_error() {
        let account = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let client = account
            .client(|mock| {
                expect_get_device(mock, account.device_response());
                mock.devices_api
                    .expect_put_keys()
                    .returning(|_, _| Err(api_error()))
                    .once();
            })
            .await;

        assert!(matches!(
            migrate(&client, &account).await,
            Err(TrustedDeviceMigrationError::Api(ApiError::Io(_)))
        ));
    }
}
