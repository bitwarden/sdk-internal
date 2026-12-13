//! Upgrades the V1 user key of a master password account to a V2 user key, without user
//! interaction.

use bitwarden_core::key_management::{
    SymmetricKeySlotId, account_cryptographic_state::WrappedAccountCryptographicState,
};
use bitwarden_sensitive_value::{ExposeSensitive as _, MasterPassword};
use thiserror::Error;

use crate::{
    UserCryptoManagementClient,
    key_rotation::{
        RotateUserKeysError,
        data::check_for_old_attachments,
        rotate_user_keys::{KeyRotationMethod, RotateUserKeysRequest, UpgradeTokenAction},
        rotation_context::{ensure_rotates_to_v2, user_key_upgrade},
        sync::sync_current_account_data,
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
    /// The stored master password does not unwrap the user key on the server, for example after a
    /// password change on another device.
    MasterPasswordOutdated,
    /// The public key encryption key pair is missing, corrupt, or does not match the public key on
    /// the server. The user regenerates it in data recovery.
    NeedsKeyPairRegeneration,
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
    /// The account on the server does not have a master password.
    #[error("The master password unlock data could not be read")]
    MasterPasswordUnlockData,
    /// The key rotation failed.
    #[error("The user key could not be rotated")]
    Rotation(#[source] RotateUserKeysError),
}

impl UserCryptoManagementClient {
    /// Upgrades the V1 user key of a master password account to a V2 user key with a key rotation.
    ///
    /// The rotation creates a V2 upgrade token. The other devices of the user stay logged in and
    /// get the V2 user key from the token, and organization administrators upgrade the account
    /// recovery keys from it. This client holds the V2 user key when the upgrade returns.
    pub async fn upgrade_user_encryption_to_v2(
        &self,
        master_password: &MasterPassword,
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

        // The server does not check the master password of a rotation. A rotation with an outdated
        // master password wraps the new user key with it, and the current master password no
        // longer unlocks the account.
        let master_password_unlock = sync
            .master_password_unlock
            .as_ref()
            .ok_or(UserEncryptionV2UpgradeError::MasterPasswordUnlockData)?;
        let master_password_is_current = master_password_unlock
            // EXPOSE: The master password derives the master key, as in an unlock.
            .unwrap_to_context(master_password.expose(), &mut key_store.context_mut())
            .is_ok();
        if !master_password_is_current {
            return Ok(UserEncryptionV2UpgradeOutcome::MasterPasswordOutdated);
        }

        let request = RotateUserKeysRequest {
            key_rotation_method: KeyRotationMethod::Password {
                // EXPOSE: The key rotation request takes the password as a `String`.
                password: master_password.expose().clone(),
            },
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
        apis::ApiClient,
        models::{
            KdfType, KeyRotationDataResponseModel, KeysResponseModel,
            MasterPasswordUnlockKdfResponseModel, MasterPasswordUnlockResponseModel,
            PrivateKeysResponseModel, ProfileResponseModel,
            PublicKeyEncryptionKeyPairResponseModel, RotateUserKeysRequestModel, SyncResponseModel,
            UserDecryptionResponseModel,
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
        Kdf, KeyStore, PublicKeyEncryptionAlgorithm, SymmetricCryptoKey, SymmetricKeyAlgorithm,
    };
    use bitwarden_encoding::B64;

    use super::*;
    use crate::UserCryptoManagementClientExt;

    const SALT: &str = "test@bitwarden.com";
    const KDF_ITERATIONS: u32 = 600_000;

    type RotationRequests = Arc<Mutex<Vec<RotateUserKeysRequestModel>>>;

    /// An unlocked client with a V1 user key and the force-upgrade-v2-encryption flag. The API
    /// mock returns a master password account, whose user key is wrapped with
    /// `server_master_password`. Returns the rotation requests that the client sends.
    async fn master_password_account_client(
        server_master_password: &str,
    ) -> (Client, RotationRequests) {
        let user_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let kdf = Kdf::PBKDF2 {
            iterations: NonZeroU32::new(KDF_ITERATIONS).expect("the iterations are not zero"),
        };
        let (wrapped_private_key, public_key, master_key_wrapped_user_key) = {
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
            let master_password_unlock = MasterPasswordUnlockData::derive(
                server_master_password,
                &kdf,
                SALT,
                SymmetricKeySlotId::User,
                &ctx,
            )
            .expect("the master password wraps the user key");
            (
                wrapped_private_key,
                public_key,
                master_password_unlock
                    .master_key_wrapped_user_key
                    .to_string(),
            )
        };

        let sync = SyncResponseModel {
            profile: Some(Box::new(ProfileResponseModel {
                account_keys: Some(Box::new(PrivateKeysResponseModel {
                    object: None,
                    signature_key_pair: None,
                    public_key_encryption_key_pair: Box::new(
                        PublicKeyEncryptionKeyPairResponseModel {
                            object: None,
                            wrapped_private_key: Some(wrapped_private_key.clone()),
                            public_key: Some(public_key.clone()),
                            signed_public_key: None,
                        },
                    ),
                    security_state: None,
                })),
                ..ProfileResponseModel::default()
            })),
            folders: Some(Vec::new()),
            ciphers: Some(Vec::new()),
            sends: Some(Vec::new()),
            user_decryption: Some(Box::new(UserDecryptionResponseModel {
                master_password_unlock: Some(Box::new(MasterPasswordUnlockResponseModel {
                    kdf: Box::new(MasterPasswordUnlockKdfResponseModel {
                        kdf_type: KdfType::PBKDF2_SHA256,
                        iterations: KDF_ITERATIONS as i32,
                        memory: None,
                        parallelism: None,
                    }),
                    master_key_encrypted_user_key: Some(master_key_wrapped_user_key),
                    salt: Some(SALT.to_string()),
                    contained_key_id: None,
                })),
                web_authn_prf_options: None,
                v2_upgrade_token: None,
                user_key_id: None,
            })),
            ..SyncResponseModel::default()
        };
        let keys = KeysResponseModel {
            object: None,
            key: None,
            public_key: Some(public_key),
            private_key: Some(wrapped_private_key),
            account_keys: None,
        };
        let rotation_requests = RotationRequests::default();
        let sent_requests = Arc::clone(&rotation_requests);
        let api_client = ApiClient::new_mocked(move |mock| {
            mock.sync_api
                .expect_get()
                .returning(move |_| Ok(sync.clone()));
            mock.accounts_key_management_api
                .expect_get_key_rotation_data()
                .returning(|| {
                    Ok(KeyRotationDataResponseModel {
                        object: None,
                        organization_password_reset_key_data: Some(Vec::new()),
                        emergency_access_key_data: Some(Vec::new()),
                        trusted_device_key_data: Some(Vec::new()),
                        passkey_key_data: Some(Vec::new()),
                    })
                });
            mock.accounts_api
                .expect_get_keys()
                .returning(move || Ok(keys.clone()));
            mock.accounts_key_management_api
                .expect_rotate_user_keys()
                .returning(move |request| {
                    sent_requests
                        .lock()
                        .expect("Mutex is not poisoned")
                        .push(request.expect("the rotation sends a request"));
                    Ok(())
                });
        });

        let client = ClientBuilder::new()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(api_client)))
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
            .set_symmetric_key(SymmetricKeySlotId::User, user_key)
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

    fn sent_requests(requests: &RotationRequests) -> usize {
        requests.lock().expect("Mutex is not poisoned").len()
    }

    #[tokio::test]
    async fn test_upgrade_with_the_current_master_password_rotates_to_a_v2_user_key() {
        let (client, rotation_requests) =
            master_password_account_client("current master password").await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&MasterPassword::from("current master password"))
            .await
            .expect("the upgrade does not fail");

        assert_eq!(outcome, UserEncryptionV2UpgradeOutcome::Upgraded);
        assert!(!user_key_is_v1(&client));
        assert_eq!(sent_requests(&rotation_requests), 1);
    }

    #[tokio::test]
    async fn test_upgrade_with_an_outdated_master_password_does_not_rotate() {
        let (client, rotation_requests) =
            master_password_account_client("current master password").await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&MasterPassword::from("outdated master password"))
            .await
            .expect("the upgrade does not fail");

        assert_eq!(
            outcome,
            UserEncryptionV2UpgradeOutcome::MasterPasswordOutdated
        );
        assert!(user_key_is_v1(&client));
        assert_eq!(sent_requests(&rotation_requests), 0);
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
            .upgrade_user_encryption_to_v2(&MasterPassword::from("master password"))
            .await
            .expect("the upgrade does not fail");

        assert_eq!(outcome, UserEncryptionV2UpgradeOutcome::AlreadyUpgraded);
    }

    #[tokio::test]
    async fn test_upgrade_of_a_locked_client_fails_without_requests() {
        let client = client_without_requests().await;

        let result = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&MasterPassword::from("master password"))
            .await;

        assert!(matches!(result, Err(UserEncryptionV2UpgradeError::UserKey)));
    }
}
