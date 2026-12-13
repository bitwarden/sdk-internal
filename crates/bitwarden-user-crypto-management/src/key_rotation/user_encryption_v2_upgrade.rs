//! Upgrades a V1 user key to a V2 user key, without user interaction.

use bitwarden_core::key_management::{
    SymmetricKeySlotId, account_cryptographic_state::WrappedAccountCryptographicState,
};
use bitwarden_local_account_settings_crypto::LocalAccountSettings;
use bitwarden_sensitive_value::ExposeSensitive as _;
use thiserror::Error;

use crate::{
    UserCryptoManagementClient,
    key_rotation::{
        RotateUserKeysError,
        data::check_for_old_attachments,
        rotate_user_keys::{RotationRequest, RotationUnlockMethod, UpgradeTokenAction},
        rotation_context::{ensure_rotates_to_v2, user_key_upgrade},
        sync::{AccountUnlockMethod, sync_current_account_data},
    },
};

/// The result of a user encryption V2 upgrade that ended without an error. Every variant other
/// than `Upgraded` and `AlreadyUpgraded` means the upgrade skipped the account.
#[derive(Debug, PartialEq, Eq)]
pub enum UserEncryptionV2UpgradeOutcome {
    /// The account has a V2 user key, and this client holds it.
    Upgraded,
    /// This client or the account on the server already has a V2 user key.
    AlreadyUpgraded,
    /// The user's own ciphers have attachments without an attachment key.
    HasOldAttachments,
    /// The account has emergency access grantees. The rotation needs the user to confirm their
    /// public keys.
    HasEmergencyAccessGrantees,
    /// The server rejects a key rotation for the account state.
    UnsupportedUnlockMethod,
    /// The stored master password does not unwrap the user key on the server, for example after a
    /// password change on another device.
    MasterPasswordOutdated,
    /// The public key encryption key pair is missing, corrupt, or does not match the public key on
    /// the server. The user regenerates it in data recovery.
    NeedsKeyPairRegeneration,
    /// The account was not upgraded, because the account has a master password and the local
    /// account settings do not hold it.
    NeedsMasterPassword,
    /// The account was not upgraded, because the account uses Key Connector and the local account
    /// settings do not hold the Key Connector key.
    NeedsKeyConnectorKey,
}

/// The user encryption V2 upgrade failed.
#[derive(Debug, Error)]
pub enum UserEncryptionV2UpgradeError {
    /// The client is locked.
    #[error("The user key could not be read")]
    UserKey,
    /// The request for the account data failed, or the server returned invalid data.
    #[error("The account data could not be synced")]
    Sync,
    /// The request for the public key failed, or the server returned an invalid public key.
    #[error("The public key encryption key pair could not be checked")]
    KeyPairCheck,
    /// The key rotation failed.
    #[error("The user key could not be rotated")]
    Rotation(#[source] RotateUserKeysError),
}

impl UserCryptoManagementClient {
    /// Upgrades the V1 user key to a V2 user key with a key rotation.
    ///
    /// The rotation re-wraps the user key for the account's unlock method: the master password,
    /// Key Connector, or trusted device encryption. It takes the master password or the Key
    /// Connector key from `local_account_settings`. The rotation creates a V2 upgrade token. The
    /// other devices of the user stay logged in and get the V2 user key from the token, and
    /// organization administrators upgrade the account recovery keys from it. This client holds the
    /// V2 user key when the upgrade returns.
    pub async fn upgrade_user_encryption_to_v2(
        &self,
        local_account_settings: &LocalAccountSettings,
    ) -> Result<UserEncryptionV2UpgradeOutcome, UserEncryptionV2UpgradeError> {
        let key_store = self.client.internal.get_key_store();

        // A rotation from a V2 user key logs the user out of their other devices.
        let user_key_is_v1 = key_store
            .context()
            .is_v1_symmetric_key(SymmetricKeySlotId::User)
            .map_err(|_| UserEncryptionV2UpgradeError::UserKey)?;
        if !user_key_is_v1 {
            return Ok(UserEncryptionV2UpgradeOutcome::AlreadyUpgraded);
        }

        ensure_rotates_to_v2(key_store, user_key_upgrade(&self.client).await)
            .map_err(UserEncryptionV2UpgradeError::Rotation)?;

        let api_client = &self.client.internal.get_api_configurations().api_client;
        let sync = sync_current_account_data(api_client)
            .await
            .map_err(|_| UserEncryptionV2UpgradeError::Sync)?;

        if matches!(
            sync.wrapped_account_cryptographic_state,
            WrappedAccountCryptographicState::V2 { .. }
        ) {
            return Ok(UserEncryptionV2UpgradeOutcome::AlreadyUpgraded);
        }

        if check_for_old_attachments(&sync.ciphers).is_err() {
            return Ok(UserEncryptionV2UpgradeOutcome::HasOldAttachments);
        }

        if !sync.emergency_access_memberships.is_empty() {
            return Ok(UserEncryptionV2UpgradeOutcome::HasEmergencyAccessGrantees);
        }

        if self
            .should_regenerate_public_key_encryption_key_pair_with_ciphers(&sync.ciphers)
            .await
            .map_err(|_| UserEncryptionV2UpgradeError::KeyPairCheck)?
        {
            return Ok(UserEncryptionV2UpgradeOutcome::NeedsKeyPairRegeneration);
        }

        let unlock_method = match &sync.account_unlock_method {
            AccountUnlockMethod::MasterPassword(master_password_unlock) => {
                let Some(master_password) = &local_account_settings.master_password else {
                    return Ok(UserEncryptionV2UpgradeOutcome::NeedsMasterPassword);
                };
                // The server does not check the master password of a rotation. A rotation with an
                // outdated master password wraps the new user key with it, and the current master
                // password no longer unlocks the account.
                let master_password_is_current = master_password_unlock
                    // EXPOSE: The master password derives the master key, as in an unlock.
                    .unwrap_to_context(master_password.expose(), &mut key_store.context_mut())
                    .is_ok();
                if !master_password_is_current {
                    return Ok(UserEncryptionV2UpgradeOutcome::MasterPasswordOutdated);
                }
                RotationUnlockMethod::Password {
                    // EXPOSE: The key rotation request takes the password as a `String`.
                    password: master_password.expose().clone(),
                }
            }
            AccountUnlockMethod::KeyConnector => {
                let Some(key_connector_key) = &local_account_settings.key_connector_key else {
                    return Ok(UserEncryptionV2UpgradeOutcome::NeedsKeyConnectorKey);
                };
                RotationUnlockMethod::KeyConnector {
                    key_connector_key: key_connector_key.clone(),
                }
            }
            AccountUnlockMethod::Tde => RotationUnlockMethod::Tde,
            AccountUnlockMethod::Unsupported => {
                return Ok(UserEncryptionV2UpgradeOutcome::UnsupportedUnlockMethod);
            }
        };

        let request = RotationRequest {
            unlock_method,
            trusted_emergency_access_public_keys: Vec::new(),
            // The V2 upgrade token replaces the trust in the organization public keys.
            trusted_organization_public_keys: Vec::new(),
            upgrade_token_action: UpgradeTokenAction::CreateIfNeeded,
        };
        // The check above found the key pair valid, so the rotation keeps it.
        let wrapped_account_cryptographic_state = sync.wrapped_account_cryptographic_state.clone();
        self.rotate_user_keys_with_sync(request, wrapped_account_cryptographic_state, sync)
            .await
            .map_err(UserEncryptionV2UpgradeError::Rotation)?;

        Ok(UserEncryptionV2UpgradeOutcome::Upgraded)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        num::NonZeroU32,
        sync::{Arc, Mutex},
    };

    use bitwarden_api_api::{
        apis::{ApiClient, ApiClientMock},
        models::{
            EmergencyAccessKeyDataResponseModel, KdfType, KeyRotationDataResponseModel,
            KeysResponseModel, MasterPasswordUnlockKdfResponseModel,
            MasterPasswordUnlockResponseModel, PrivateKeysResponseModel, ProfileResponseModel,
            PublicKeyEncryptionKeyPairResponseModel, RotateUserKeysRequestModel, SyncResponseModel,
            UnlockMethod, UserDecryptionResponseModel,
        },
    };
    use bitwarden_core::{
        Client, ClientBuilder,
        client::ApiConfigurations,
        key_management::{
            KeySlotIds, MasterPasswordUnlockData, state_bridge::test_support::InMemoryStateBridge,
        },
    };
    use bitwarden_crypto::{
        EncString, Kdf, KeyConnectorKey, KeyStore, PublicKeyEncryptionAlgorithm,
        SymmetricCryptoKey, SymmetricKeyAlgorithm,
    };
    use bitwarden_encoding::B64;
    use bitwarden_sensitive_value::MasterPassword;

    use super::*;
    use crate::UserCryptoManagementClientExt;

    /// How the account on the server unlocks.
    #[derive(Clone, Copy)]
    enum AccountUnlock {
        MasterPassword,
        KeyConnector,
        Tde,
    }

    /// The account on the server, as the API mock returns it.
    struct ServerAccount {
        unlock: AccountUnlock,
        has_emergency_access_grantee: bool,
        has_key_pair: bool,
        /// Whether the profile has a user key wrapped with the master key or the Key Connector
        /// key.
        has_wrapped_user_key: bool,
    }

    impl ServerAccount {
        fn new(unlock: AccountUnlock) -> Self {
            Self {
                unlock,
                has_emergency_access_grantee: false,
                has_key_pair: true,
                has_wrapped_user_key: !matches!(unlock, AccountUnlock::Tde),
            }
        }
    }

    type RotationRequests = Arc<Mutex<Vec<RotateUserKeysRequestModel>>>;

    /// The master password that wraps the user key on the server.
    const MASTER_PASSWORD: &str = "master password";
    const SALT: &str = "test@bitwarden.com";
    const KDF_ITERATIONS: u32 = 600_000;

    /// A V1 user key and the account's public key encryption key pair, wrapped with it.
    struct V1Keys {
        user_key: SymmetricCryptoKey,
        wrapped_private_key: String,
        public_key: String,
        /// The user key, wrapped with the master key of [`MASTER_PASSWORD`].
        master_key_wrapped_user_key: String,
    }

    fn v1_keys() -> V1Keys {
        let user_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let key_store = KeyStore::<KeySlotIds>::default();
        let mut ctx = key_store.context_mut();
        #[allow(deprecated)]
        ctx.set_symmetric_key(SymmetricKeySlotId::User, user_key.clone())
            .expect("the context is mutable");
        let private_key = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let wrapped_private_key = ctx
            .wrap_private_key(SymmetricKeySlotId::User, private_key)
            .expect("the user key wraps the private key")
            .to_string();
        let public_key = B64::from(
            ctx.get_public_key(private_key)
                .expect("the private key is in the context")
                .to_der()
                .expect("the public key encodes"),
        )
        .to_string();
        let master_key_wrapped_user_key = MasterPasswordUnlockData::derive(
            MASTER_PASSWORD,
            &Kdf::PBKDF2 {
                iterations: NonZeroU32::new(KDF_ITERATIONS).expect("the iterations are not zero"),
            },
            SALT,
            SymmetricKeySlotId::User,
            &ctx,
        )
        .expect("the master password wraps the user key")
        .master_key_wrapped_user_key
        .to_string();
        V1Keys {
            user_key,
            wrapped_private_key,
            public_key,
            master_key_wrapped_user_key,
        }
    }

    fn mock_server_account(
        mock: &mut ApiClientMock,
        account: &ServerAccount,
        keys: &V1Keys,
        rotation_requests: &RotationRequests,
    ) {
        let master_password_unlock =
            matches!(account.unlock, AccountUnlock::MasterPassword).then(|| {
                Box::new(MasterPasswordUnlockResponseModel {
                    kdf: Box::new(MasterPasswordUnlockKdfResponseModel {
                        kdf_type: KdfType::PBKDF2_SHA256,
                        iterations: KDF_ITERATIONS as i32,
                        memory: None,
                        parallelism: None,
                    }),
                    master_key_encrypted_user_key: Some(keys.master_key_wrapped_user_key.clone()),
                    salt: Some(SALT.to_string()),
                    contained_key_id: None,
                })
            });
        let sync = SyncResponseModel {
            profile: Some(Box::new(ProfileResponseModel {
                account_keys: Some(Box::new(PrivateKeysResponseModel {
                    object: None,
                    signature_key_pair: None,
                    public_key_encryption_key_pair: Box::new(
                        PublicKeyEncryptionKeyPairResponseModel {
                            object: None,
                            wrapped_private_key: Some(keys.wrapped_private_key.clone()),
                            public_key: Some(keys.public_key.clone()),
                            signed_public_key: None,
                        },
                    ),
                    security_state: None,
                })),
                uses_key_connector: Some(matches!(account.unlock, AccountUnlock::KeyConnector)),
                key: account
                    .has_wrapped_user_key
                    .then(|| keys.master_key_wrapped_user_key.clone()),
                ..ProfileResponseModel::default()
            })),
            folders: Some(Vec::new()),
            ciphers: Some(Vec::new()),
            sends: Some(Vec::new()),
            user_decryption: Some(Box::new(UserDecryptionResponseModel {
                master_password_unlock,
                web_authn_prf_options: None,
                v2_upgrade_token: None,
                user_key_id: None,
            })),
            ..SyncResponseModel::default()
        };
        mock.sync_api
            .expect_get()
            .returning(move |_| Ok(sync.clone()));

        let emergency_access_key_data = if account.has_emergency_access_grantee {
            vec![EmergencyAccessKeyDataResponseModel {
                object: None,
                id: Some(uuid::Uuid::new_v4()),
                grantee_id: Some(uuid::Uuid::new_v4()),
                grantee_name: Some("Grantee".to_string()),
                grantee_email: Some("grantee@bitwarden.com".to_string()),
                public_key: Some(keys.public_key.clone()),
            }]
        } else {
            Vec::new()
        };
        mock.accounts_key_management_api
            .expect_get_key_rotation_data()
            .returning(move || {
                Ok(KeyRotationDataResponseModel {
                    object: None,
                    organization_password_reset_key_data: Some(Vec::new()),
                    emergency_access_key_data: Some(emergency_access_key_data.clone()),
                    trusted_device_key_data: Some(Vec::new()),
                    passkey_key_data: Some(Vec::new()),
                })
            });

        let keys_response = account.has_key_pair.then(|| KeysResponseModel {
            object: None,
            key: None,
            public_key: Some(keys.public_key.clone()),
            private_key: Some(keys.wrapped_private_key.clone()),
            account_keys: None,
        });
        // The upgrade checks the key pair at most once.
        mock.accounts_api
            .expect_get_keys()
            .times(..=1)
            .returning(move || match &keys_response {
                Some(keys_response) => Ok(keys_response.clone()),
                None => Err(bitwarden_api_api::apis::Error::Response(
                    bitwarden_api_api::apis::ResponseContent {
                        status: reqwest::StatusCode::NOT_FOUND,
                        message: "Not Found".to_string(),
                    },
                )),
            });

        let rotation_requests = Arc::clone(rotation_requests);
        mock.accounts_key_management_api
            .expect_rotate_user_keys()
            .returning(move |request| {
                rotation_requests
                    .lock()
                    .expect("Mutex is not poisoned")
                    .push(request.expect("the rotation sends a request"));
                Ok(())
            });
    }

    /// An unlocked client with a V1 user key and the force-upgrade-v2-encryption flag, whose API
    /// mock returns `account`. Returns the rotation requests that the client sends.
    async fn client(account: ServerAccount) -> (Client, RotationRequests) {
        let keys = v1_keys();
        let rotation_requests = RotationRequests::default();
        let client = ClientBuilder::new()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(|mock| {
                    mock_server_account(mock, &account, &keys, &rotation_requests)
                }),
            )))
            .build();
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        client
            .flags()
            .load([("force-upgrade-v2-encryption".to_string(), true)].into())
            .await;
        #[allow(deprecated)]
        client
            .internal
            .get_key_store()
            .context_mut()
            .set_symmetric_key(SymmetricKeySlotId::User, keys.user_key)
            .expect("the context is mutable");
        (client, rotation_requests)
    }

    fn user_key_is_v1(client: &Client) -> bool {
        client
            .internal
            .get_key_store()
            .context()
            .is_v1_symmetric_key(SymmetricKeySlotId::User)
            .expect("the user key is in the context")
    }

    fn sent_requests(requests: &RotationRequests) -> Vec<RotateUserKeysRequestModel> {
        requests.lock().expect("Mutex is not poisoned").clone()
    }

    #[tokio::test]
    async fn test_upgrade_of_a_master_password_account_rotates_with_the_stored_master_password() {
        let (client, rotation_requests) =
            client(ServerAccount::new(AccountUnlock::MasterPassword)).await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings {
                master_password: Some(MasterPassword::from(MASTER_PASSWORD)),
                key_connector_key: None,
            })
            .await
            .expect("the upgrade does not fail");

        assert_eq!(outcome, UserEncryptionV2UpgradeOutcome::Upgraded);
        assert!(!user_key_is_v1(&client));
        let requests = sent_requests(&rotation_requests);
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].unlock_method_data.unlock_method,
            UnlockMethod::MasterPassword
        );
        assert!(requests[0].unlock_data.v2_upgrade_token.is_some());
    }

    #[tokio::test]
    async fn test_upgrade_of_a_master_password_account_with_an_outdated_stored_master_password_does_not_rotate()
     {
        let (client, rotation_requests) =
            client(ServerAccount::new(AccountUnlock::MasterPassword)).await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings {
                master_password: Some(MasterPassword::from("outdated master password")),
                key_connector_key: None,
            })
            .await
            .expect("the upgrade does not fail");

        assert_eq!(
            outcome,
            UserEncryptionV2UpgradeOutcome::MasterPasswordOutdated
        );
        assert!(user_key_is_v1(&client));
        assert!(sent_requests(&rotation_requests).is_empty());
    }

    #[tokio::test]
    async fn test_upgrade_of_a_key_connector_account_wraps_the_new_user_key_with_the_stored_key_connector_key()
     {
        let (client, rotation_requests) =
            client(ServerAccount::new(AccountUnlock::KeyConnector)).await;
        let key_connector_key = KeyConnectorKey::make();

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings {
                master_password: None,
                key_connector_key: Some(key_connector_key.clone()),
            })
            .await
            .expect("the upgrade does not fail");

        assert_eq!(outcome, UserEncryptionV2UpgradeOutcome::Upgraded);
        assert!(!user_key_is_v1(&client));
        let requests = sent_requests(&rotation_requests);
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].unlock_method_data.unlock_method,
            UnlockMethod::KeyConnector
        );
        let wrapped_user_key: EncString = requests[0]
            .unlock_method_data
            .key_connector_key_wrapped_user_key
            .as_deref()
            .expect("the rotation wraps the user key with the Key Connector key")
            .parse()
            .expect("the wrapped user key parses");
        #[allow(deprecated)]
        let new_user_key = client
            .internal
            .get_key_store()
            .context()
            .dangerous_get_symmetric_key(SymmetricKeySlotId::User)
            .expect("the user key is in the context")
            .clone();
        assert_eq!(
            key_connector_key
                .decrypt_user_key(wrapped_user_key)
                .expect("the stored Key Connector key unwraps the new user key"),
            new_user_key
        );
    }

    #[tokio::test]
    async fn test_upgrade_of_a_tde_account_rotates_without_local_account_settings() {
        let (client, rotation_requests) = client(ServerAccount::new(AccountUnlock::Tde)).await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings::default())
            .await
            .expect("the upgrade does not fail");

        assert_eq!(outcome, UserEncryptionV2UpgradeOutcome::Upgraded);
        assert!(!user_key_is_v1(&client));
        let requests = sent_requests(&rotation_requests);
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].unlock_method_data.unlock_method,
            UnlockMethod::Tde
        );
    }

    #[tokio::test]
    async fn test_upgrade_of_a_master_password_account_without_a_stored_master_password_needs_the_master_password()
     {
        let (client, rotation_requests) =
            client(ServerAccount::new(AccountUnlock::MasterPassword)).await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings::default())
            .await
            .expect("the upgrade does not fail");

        assert_eq!(outcome, UserEncryptionV2UpgradeOutcome::NeedsMasterPassword);
        assert!(user_key_is_v1(&client));
        assert!(sent_requests(&rotation_requests).is_empty());
    }

    #[tokio::test]
    async fn test_upgrade_of_a_key_connector_account_without_a_stored_key_connector_key_needs_the_key_connector_key()
     {
        let (client, rotation_requests) =
            client(ServerAccount::new(AccountUnlock::KeyConnector)).await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings::default())
            .await
            .expect("the upgrade does not fail");

        assert_eq!(
            outcome,
            UserEncryptionV2UpgradeOutcome::NeedsKeyConnectorKey
        );
        assert!(user_key_is_v1(&client));
        assert!(sent_requests(&rotation_requests).is_empty());
    }

    #[tokio::test]
    async fn test_upgrade_of_an_account_without_a_master_password_or_key_connector_but_with_a_wrapped_user_key_does_not_rotate()
     {
        let (client, rotation_requests) = client(ServerAccount {
            has_wrapped_user_key: true,
            ..ServerAccount::new(AccountUnlock::Tde)
        })
        .await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings::default())
            .await
            .expect("the upgrade does not fail");

        assert_eq!(
            outcome,
            UserEncryptionV2UpgradeOutcome::UnsupportedUnlockMethod
        );
        assert!(user_key_is_v1(&client));
        assert!(sent_requests(&rotation_requests).is_empty());
    }

    #[tokio::test]
    async fn test_upgrade_of_an_account_with_emergency_access_grantees_does_not_rotate() {
        let (client, rotation_requests) = client(ServerAccount {
            has_emergency_access_grantee: true,
            ..ServerAccount::new(AccountUnlock::Tde)
        })
        .await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings::default())
            .await
            .expect("the upgrade does not fail");

        assert_eq!(
            outcome,
            UserEncryptionV2UpgradeOutcome::HasEmergencyAccessGrantees
        );
        assert!(user_key_is_v1(&client));
        assert!(sent_requests(&rotation_requests).is_empty());
    }

    #[tokio::test]
    async fn test_upgrade_of_an_account_without_a_key_pair_needs_key_pair_regeneration() {
        let (client, rotation_requests) = client(ServerAccount {
            has_key_pair: false,
            ..ServerAccount::new(AccountUnlock::Tde)
        })
        .await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings::default())
            .await
            .expect("the upgrade does not fail");

        assert_eq!(
            outcome,
            UserEncryptionV2UpgradeOutcome::NeedsKeyPairRegeneration
        );
        assert!(user_key_is_v1(&client));
        assert!(sent_requests(&rotation_requests).is_empty());
    }

    /// A client with the force-upgrade-v2-encryption flag, whose API mock fails any request.
    async fn client_without_requests() -> Client {
        let client = ClientBuilder::new()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(|_| {}),
            )))
            .build();
        client
            .flags()
            .load([("force-upgrade-v2-encryption".to_string(), true)].into())
            .await;
        client
    }

    #[tokio::test]
    async fn test_upgrade_with_a_v2_user_key_is_already_upgraded_without_requests() {
        let client = client_without_requests().await;
        #[allow(deprecated)]
        client
            .internal
            .get_key_store()
            .context_mut()
            .set_symmetric_key(
                SymmetricKeySlotId::User,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XChaCha20Poly1305),
            )
            .expect("the context is mutable");

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings::default())
            .await
            .expect("the upgrade does not fail");

        assert_eq!(outcome, UserEncryptionV2UpgradeOutcome::AlreadyUpgraded);
    }

    #[tokio::test]
    async fn test_upgrade_of_a_locked_client_fails_without_requests() {
        let client = client_without_requests().await;

        let result = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings::default())
            .await;

        assert!(matches!(result, Err(UserEncryptionV2UpgradeError::UserKey)));
    }
}
