//! Replaces the RSA key pair of this trusted device with a composite ML-KEM key pair, since RSA is
//! not post-quantum safe.
//!
//! Each device migrates its own trusted device encryption (TDE) enrollment, since the device key
//! that protects the private key exists only on the device. The device key stays the same, so the
//! local state needs no update.
//!
//! A user encryption V2 upgrade on another device can overlap with saving an enrollment on this
//! device. The enrollment on the server is then outdated, and the next run replaces it:
//! - An enrollment that contains the V1 user key makes later user key rotations fail. The migration
//!   recognizes the V1 user key with the V2 upgrade token.
//! - An enrollment with the RSA public key, written back by the V2 upgrade, does not match the new
//!   private key. The migration handles it like any other RSA enrollment.
//!
//! An enrollment for any other user key stays unchanged.

use std::sync::Arc;

use bitwarden_api_api::models::{DeviceKeysRequestModel, DeviceResponseModel};
use bitwarden_core::{
    ApiError, Client, FlagsClient, FromClient, MissingFieldError,
    client::ApiConfigurations,
    key_management::{KeySlotIds, SymmetricKeySlotId, state_bridge::StateBridgeClient},
    require,
};
use bitwarden_crypto::{
    CryptoError, Decryptable, EncString, KeyStore, KeyStoreContext, PrimitiveEncryptable,
    PublicKey, PublicKeyEncryptionAlgorithm, SymmetricCryptoKey, UnsignedSharedKey,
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
            Ok(true) => info!("Replaced the key pair of the trusted device"),
            Ok(false) => {}
            Err(e) => warn!("Failed to replace the key pair of the trusted device: {e}"),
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

    /// Returns whether the key pair of the device was replaced.
    async fn migrate(
        &self,
        device_identifier: &str,
        device_key: SymmetricCryptoKey,
    ) -> Result<bool, TrustedDeviceMigrationError> {
        let devices_api = self.api_configurations.api_client.devices_api();

        let device = devices_api.get_by_identifier(device_identifier).await?;
        if device.is_trusted != Some(true) {
            return Ok(false);
        }

        let has_ml_kem_key_pair = has_ml_kem_key_pair(&device)?;
        let encrypted_public_key = require!(device.encrypted_public_key)
            .parse()
            .map_err(TrustedDeviceMigrationError::InvalidEnrollment)?;
        if self.belongs_to_current_user_key(&encrypted_public_key) {
            if has_ml_kem_key_pair {
                return Ok(false);
            }
        } else if !self
            .belongs_to_upgraded_v1_user_key(&encrypted_public_key)
            .await
        {
            // After a user key rotation on another device, this device can still hold the previous
            // user key. The server accepts an enrollment for any user key, so an enrollment for the
            // previous user key would replace the valid one.
            return Err(TrustedDeviceMigrationError::UserKeyMismatch);
        }

        let device_keys = self.make_device_keys(device_key)?;
        devices_api
            .put_keys(device_identifier, Some(device_keys))
            .await?;
        Ok(true)
    }

    fn belongs_to_current_user_key(&self, encrypted_public_key: &EncString) -> bool {
        decrypts_public_key(
            encrypted_public_key,
            SymmetricKeySlotId::User,
            &mut self.key_store.context_mut(),
        )
    }

    /// Whether the enrollment belongs to the V1 user key that the current V2 user key replaced. The
    /// V2 upgrade token gives the V1 user key only to a client that holds the matching V2 user key.
    async fn belongs_to_upgraded_v1_user_key(&self, encrypted_public_key: &EncString) -> bool {
        let Some(v2_upgrade_token) = self.state_bridge.get_v2_upgrade_token().await else {
            return false;
        };

        let mut ctx = self.key_store.context_mut();
        v2_upgrade_token
            .unwrap_v1(SymmetricKeySlotId::User, &mut ctx)
            .is_ok_and(|v1_user_key| {
                decrypts_public_key(encrypted_public_key, v1_user_key, &mut ctx)
            })
    }

    /// Makes a composite ML-KEM key pair for the device, protected by the existing `device_key`.
    fn make_device_keys(
        &self,
        device_key: SymmetricCryptoKey,
    ) -> Result<DeviceKeysRequestModel, TrustedDeviceMigrationError> {
        let mut ctx = self.key_store.context_mut();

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

fn decrypts_public_key(
    encrypted_public_key: &EncString,
    user_key: SymmetricKeySlotId,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> bool {
    let public_key: Result<PublicKey, CryptoError> = encrypted_public_key.decrypt(ctx, user_key);
    public_key.is_ok()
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
        key_management::{V2UpgradeToken, state_bridge::test_support::InMemoryStateBridge},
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

        /// The account after a user encryption V2 upgrade that left the enrollment of the V1 user
        /// key on the server.
        fn upgrade_without_enrollment(self) -> (Self, V2UpgradeToken) {
            let user_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
            let key_store = KeyStore::<KeySlotIds>::default();
            let mut ctx = key_store.context_mut();
            let v1_user_key = ctx.add_local_symmetric_key(self.user_key);
            let v2_user_key = ctx.add_local_symmetric_key(user_key.clone());
            let v2_upgrade_token = V2UpgradeToken::create(v1_user_key, v2_user_key, &ctx)
                .expect("the user keys are valid");
            (Self { user_key, ..self }, v2_upgrade_token)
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

        async fn ml_kem_device_response(&self) -> DeviceResponseModel {
            let keys = TrustedDevicePostQuantumMigration::from_client(&self.client(|_| {}).await)
                .make_device_keys(self.device_key())
                .expect("the user key is valid");
            DeviceResponseModel {
                encrypted_user_key: Some(keys.encrypted_user_key),
                encrypted_public_key: Some(keys.encrypted_public_key),
                ..self.device_response()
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

    async fn assert_enrollment_is_replaced(
        account: TestAccount,
        device: DeviceResponseModel,
        v2_upgrade_token: Option<V2UpgradeToken>,
    ) {
        let request = Arc::new(Mutex::new(None));
        let sent_request = Arc::clone(&request);
        let client = account
            .client(|mock| {
                expect_get_device(mock, device);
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
        if let Some(v2_upgrade_token) = v2_upgrade_token {
            client
                .km_state_bridge()
                .set_v2_upgrade_token(&v2_upgrade_token)
                .await;
        }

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
        let account = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let device = account.device_response();
        assert_enrollment_is_replaced(account, device, None).await;
    }

    #[tokio::test]
    async fn test_rsa_enrollment_of_v2_user_key_is_replaced() {
        let account = TestAccount::new(SymmetricKeyAlgorithm::XAes256Gcm);
        let device = account.device_response();
        assert_enrollment_is_replaced(account, device, None).await;
    }

    /// The API mock fails any request that the test does not expect, here `put_keys`.
    #[tokio::test]
    async fn test_post_quantum_enrollment_is_kept() {
        let account = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let device = account.ml_kem_device_response().await;
        let client = account.client(|mock| expect_get_device(mock, device)).await;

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
    async fn test_post_quantum_enrollment_of_another_user_key_is_kept() {
        let account = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let device = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac)
            .ml_kem_device_response()
            .await;
        let client = account.client(|mock| expect_get_device(mock, device)).await;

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

    #[tokio::test]
    async fn test_rsa_enrollment_of_v1_user_key_is_replaced_after_v2_upgrade() {
        let account = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let device = account.device_response();
        let (account, v2_upgrade_token) = account.upgrade_without_enrollment();

        assert_enrollment_is_replaced(account, device, Some(v2_upgrade_token)).await;
    }

    #[tokio::test]
    async fn test_post_quantum_enrollment_of_v1_user_key_is_replaced_after_v2_upgrade() {
        let account = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let device = account.ml_kem_device_response().await;
        let (account, v2_upgrade_token) = account.upgrade_without_enrollment();

        assert_enrollment_is_replaced(account, device, Some(v2_upgrade_token)).await;
    }

    #[tokio::test]
    async fn test_enrollment_of_another_user_key_is_kept_after_v2_upgrade() {
        let (account, v2_upgrade_token) =
            TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac).upgrade_without_enrollment();
        let rotated = TestAccount::new(SymmetricKeyAlgorithm::XAes256Gcm);
        let client = account
            .client(|mock| expect_get_device(mock, rotated.device_response()))
            .await;
        client
            .km_state_bridge()
            .set_v2_upgrade_token(&v2_upgrade_token)
            .await;

        assert!(matches!(
            migrate(&client, &account).await,
            Err(TrustedDeviceMigrationError::UserKeyMismatch)
        ));
    }

    /// A client that holds the V1 user key does not replace the enrollment of the V2 user key, even
    /// when its state already has the V2 upgrade token.
    #[tokio::test]
    async fn test_enrollment_of_v2_user_key_is_kept_by_client_with_v1_user_key() {
        let stale = TestAccount::new(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let v1_user_key = stale.user_key.clone();
        let (upgraded, v2_upgrade_token) = stale.upgrade_without_enrollment();
        let device = upgraded.ml_kem_device_response().await;
        let stale = TestAccount {
            user_key: v1_user_key,
            ..upgraded
        };
        let client = stale.client(|mock| expect_get_device(mock, device)).await;
        client
            .km_state_bridge()
            .set_v2_upgrade_token(&v2_upgrade_token)
            .await;

        assert!(matches!(
            migrate(&client, &stale).await,
            Err(TrustedDeviceMigrationError::UserKeyMismatch)
        ));
    }
}
