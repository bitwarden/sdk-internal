//! Upgrades a V1 user key to a V2 user key with a key rotation, without user interaction.
//!
//! The rotation re-wraps the user key for the unlock method of the account: a master password
//! account with the stored master password, a TDE (trusted device encryption) account for each
//! trusted device, and a Key Connector account with its Key Connector key. The Key Connector key
//! comes from the local account settings, or from the Key Connector of the organization that
//! manages the account.
//!
//! The upgrade checks the local account data before it syncs, and the same checks on the synced
//! account data before it rotates. The second check covers a device whose local data is behind
//! the server, for example after another device upgraded the account or changed the master
//! password.

use std::sync::Arc;

use bitwarden_core::{
    client::FromClientPart,
    key_management::{
        KeySlotIds, MasterPasswordUnlockData, SymmetricKeySlotId,
        account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::KeyStore;
use bitwarden_local_account_settings_crypto::LocalAccountSettings;
use bitwarden_sensitive_value::ExposeSensitive as _;
use bitwarden_state::repository::Repository;
use bitwarden_vault::Cipher;
use thiserror::Error;

use crate::{
    UserCryptoManagementClient,
    key_connector_key::{FetchVerifiedKeyConnectorKeyError, fetch_verified_key_connector_key},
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
    /// The stored master password does not unwrap the user key, for example after a password
    /// change on another device.
    MasterPasswordOutdated,
    /// The stored Key Connector key does not unwrap the user key on the server.
    KeyConnectorKeyOutdated,
    /// The Key Connector key from the Key Connector URL in the synced account data does not unwrap
    /// the user key on the server to the user key of this client.
    FetchedKeyConnectorKeyMismatch,
    /// The public key encryption key pair is missing, corrupt, or does not match the public key on
    /// the server. The user regenerates it in data recovery.
    NeedsKeyPairRegeneration,
    /// The account has a master password, and the local account settings do not hold it.
    NeedsMasterPassword,
    /// The account uses Key Connector, and the local account settings do not hold the Key
    /// Connector key.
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
    /// The request to Key Connector failed, or Key Connector returned an invalid key.
    #[error("The Key Connector key could not be fetched")]
    KeyConnectorKey,
    /// The request for the public key failed, or the server returned an invalid public key.
    #[error("The public key encryption key pair could not be checked")]
    KeyPairCheck,
    /// The key rotation failed.
    #[error("The user key could not be rotated")]
    Rotation(#[source] RotateUserKeysError),
}

/// The account data that the user encryption V2 upgrade checks, from the local state or from a
/// sync.
struct UpgradeCheckData<'a> {
    /// `None` when the local state does not hold the account cryptographic state.
    account_cryptographic_state: Option<&'a WrappedAccountCryptographicState>,
    unlock_method: &'a AccountUnlockMethod,
    /// `None` when the client does not register the cipher repository, or the repository cannot
    /// list the ciphers.
    ciphers: Option<&'a [Cipher]>,
}

/// Returns the rotation unlock method of the account, or the outcome that skips the upgrade.
fn check_upgrade(
    data: &UpgradeCheckData,
    local_account_settings: &LocalAccountSettings,
    key_store: &KeyStore<KeySlotIds>,
) -> Result<RotationUnlockMethod, UserEncryptionV2UpgradeOutcome> {
    if matches!(
        data.account_cryptographic_state,
        Some(WrappedAccountCryptographicState::V2 { .. })
    ) {
        return Err(UserEncryptionV2UpgradeOutcome::AlreadyUpgraded);
    }

    if data
        .ciphers
        .is_some_and(|ciphers| check_for_old_attachments(ciphers).is_err())
    {
        return Err(UserEncryptionV2UpgradeOutcome::HasOldAttachments);
    }

    match data.unlock_method {
        AccountUnlockMethod::MasterPassword(master_password_unlock) => {
            let Some(master_password) = &local_account_settings.master_password else {
                return Err(UserEncryptionV2UpgradeOutcome::NeedsMasterPassword);
            };
            // The server does not check the master password of a rotation. A rotation with an
            // outdated master password wraps the new user key with it, and the current master
            // password no longer unlocks the account.
            let master_password_is_current = master_password_unlock
                // EXPOSE: The master password derives the master key, as in an unlock.
                .unwrap_to_context(master_password.expose(), &mut key_store.context_mut())
                .is_ok();
            if !master_password_is_current {
                return Err(UserEncryptionV2UpgradeOutcome::MasterPasswordOutdated);
            }
            Ok(RotationUnlockMethod::Password {
                // EXPOSE: The key rotation request takes the password as a `String`.
                password: master_password.expose().clone(),
            })
        }
        AccountUnlockMethod::Tde => Ok(RotationUnlockMethod::Tde),
        AccountUnlockMethod::KeyConnector {
            key_connector_wrapped_user_key,
            ..
        } => {
            let Some(key_connector_key) = &local_account_settings.key_connector_key else {
                return Err(UserEncryptionV2UpgradeOutcome::NeedsKeyConnectorKey);
            };
            // A rotation with an outdated Key Connector key wraps the new user key with it, and the
            // Key Connector key on the Key Connector server no longer unlocks the account.
            if let Some(key_connector_wrapped_user_key) = key_connector_wrapped_user_key {
                let key_connector_key_is_current = key_connector_key
                    .unwrap_and_verify_user_key(
                        key_connector_wrapped_user_key.clone(),
                        SymmetricKeySlotId::User,
                        &key_store.context(),
                    )
                    .is_ok();
                if !key_connector_key_is_current {
                    return Err(UserEncryptionV2UpgradeOutcome::KeyConnectorKeyOutdated);
                }
            }
            Ok(RotationUnlockMethod::KeyConnector {
                key_connector_key: key_connector_key.clone(),
            })
        }
        AccountUnlockMethod::Unsupported => {
            Err(UserEncryptionV2UpgradeOutcome::UnsupportedUnlockMethod)
        }
    }
}

/// Reads the unlock method of the account from the local state. A master password account has
/// local master password unlock data. An account with a stored Key Connector key is a Key
/// Connector account. Any other account checks as a TDE account: it can be a TDE account, a Key
/// Connector account without a stored Key Connector key, or an account that the server rejects a
/// key rotation for. The check on the synced account data tells these apart.
fn local_unlock_method(
    master_password_unlock: Option<MasterPasswordUnlockData>,
    local_account_settings: &LocalAccountSettings,
) -> AccountUnlockMethod {
    match master_password_unlock {
        Some(master_password_unlock) => AccountUnlockMethod::MasterPassword(master_password_unlock),
        None if local_account_settings.key_connector_key.is_some() => {
            AccountUnlockMethod::KeyConnector {
                key_connector_wrapped_user_key: None,
                key_connector_url: None,
            }
        }
        None => AccountUnlockMethod::Tde,
    }
}

impl UserCryptoManagementClient {
    /// Checks with the local account data whether the user encryption V2 upgrade can run, without
    /// requests to the server.
    ///
    /// Returns the outcome that skips the upgrade, or `None` if the local data allows the upgrade.
    /// The master password and the Key Connector key come from `local_account_settings`.
    /// [`Self::upgrade_user_encryption_to_v2`] runs the same checks on the synced account data.
    pub async fn check_user_encryption_v2_upgrade(
        &self,
        local_account_settings: &LocalAccountSettings,
    ) -> Result<Option<UserEncryptionV2UpgradeOutcome>, UserEncryptionV2UpgradeError> {
        if let Some(outcome) = self.check_user_key_upgrade().await? {
            return Ok(Some(outcome));
        }

        let state_bridge = self.client.km_state_bridge();
        let account_cryptographic_state = state_bridge.get_account_cryptographic_state().await;
        let unlock_method = local_unlock_method(
            state_bridge.get_masterpassword_unlock_data().await,
            local_account_settings,
        );
        let ciphers = self.local_ciphers().await;
        let data = UpgradeCheckData {
            account_cryptographic_state: account_cryptographic_state.as_ref(),
            unlock_method: &unlock_method,
            ciphers: ciphers.as_deref(),
        };
        let key_store = self.client.internal.get_key_store();
        Ok(check_upgrade(&data, local_account_settings, key_store).err())
    }

    /// Upgrades the V1 user key to a V2 user key with a key rotation.
    ///
    /// The rotation re-wraps the user key for the account's unlock method: the master password,
    /// TDE, or Key Connector. It takes the master password or the Key Connector key from
    /// `local_account_settings`. Without a stored Key Connector key, it fetches the key from the
    /// Key Connector of the organization that manages the account. The rotation creates a V2
    /// upgrade token. The other devices of the user stay logged in and get the V2 user key from the
    /// token, and organization administrators upgrade the account recovery keys from it. This
    /// client holds the V2 user key when the upgrade returns.
    pub async fn upgrade_user_encryption_to_v2(
        &self,
        local_account_settings: &LocalAccountSettings,
    ) -> Result<UserEncryptionV2UpgradeOutcome, UserEncryptionV2UpgradeError> {
        if let Some(outcome) = self.check_user_key_upgrade().await? {
            return Ok(outcome);
        }

        let api_client = &self.client.internal.get_api_configurations().api_client;
        let sync = sync_current_account_data(api_client)
            .await
            .map_err(|_| UserEncryptionV2UpgradeError::Sync)?;

        let data = UpgradeCheckData {
            account_cryptographic_state: Some(&sync.wrapped_account_cryptographic_state),
            unlock_method: &sync.account_unlock_method,
            ciphers: Some(&sync.ciphers),
        };
        // Without a stored Key Connector key, the key comes from the Key Connector of the
        // organization that manages the account, after the other checks pass.
        let key_connector = match &sync.account_unlock_method {
            AccountUnlockMethod::KeyConnector {
                key_connector_wrapped_user_key: Some(key_connector_wrapped_user_key),
                key_connector_url: Some(key_connector_url),
            } => Some((key_connector_url, key_connector_wrapped_user_key)),
            _ => None,
        };
        let key_store = self.client.internal.get_key_store();
        let checked_unlock_method = match check_upgrade(&data, local_account_settings, key_store) {
            Ok(unlock_method) => Some(unlock_method),
            Err(UserEncryptionV2UpgradeOutcome::NeedsKeyConnectorKey) => None,
            Err(outcome) => return Ok(outcome),
        };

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

        let unlock_method = match (checked_unlock_method, key_connector) {
            (Some(unlock_method), _) => unlock_method,
            (None, Some((key_connector_url, key_connector_wrapped_user_key))) => {
                match fetch_verified_key_connector_key(
                    &self.client.internal,
                    key_connector_url,
                    key_connector_wrapped_user_key,
                )
                .await
                {
                    Ok(key_connector_key) => {
                        RotationUnlockMethod::KeyConnector { key_connector_key }
                    }
                    Err(FetchVerifiedKeyConnectorKeyError::Fetch) => {
                        return Err(UserEncryptionV2UpgradeError::KeyConnectorKey);
                    }
                    Err(FetchVerifiedKeyConnectorKeyError::Verification) => {
                        return Ok(UserEncryptionV2UpgradeOutcome::FetchedKeyConnectorKeyMismatch);
                    }
                }
            }
            (None, None) => return Ok(UserEncryptionV2UpgradeOutcome::NeedsKeyConnectorKey),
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

    /// Returns `AlreadyUpgraded` if this client holds a V2 user key. Fails if the rotation would
    /// keep a V1 user key.
    async fn check_user_key_upgrade(
        &self,
    ) -> Result<Option<UserEncryptionV2UpgradeOutcome>, UserEncryptionV2UpgradeError> {
        let key_store = self.client.internal.get_key_store();

        // A rotation from a V2 user key logs the user out of their other devices.
        let user_key_is_v1 = key_store
            .context()
            .is_v1_symmetric_key(SymmetricKeySlotId::User)
            .map_err(|_| UserEncryptionV2UpgradeError::UserKey)?;
        if !user_key_is_v1 {
            return Ok(Some(UserEncryptionV2UpgradeOutcome::AlreadyUpgraded));
        }

        ensure_rotates_to_v2(key_store, user_key_upgrade(&self.client).await)
            .map_err(UserEncryptionV2UpgradeError::Rotation)?;

        Ok(None)
    }

    /// The ciphers in the local cipher repository, or `None` if the client does not register it
    /// or it cannot list the ciphers.
    async fn local_ciphers(&self) -> Option<Vec<Cipher>> {
        let repository: Option<Arc<dyn Repository<Cipher>>> = self.client.get_part();
        repository?.list().await.ok()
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
            MasterPasswordUnlockResponseModel, OrganizationUserType, PrivateKeysResponseModel,
            ProfileOrganizationResponseModel, ProfileResponseModel,
            PublicKeyEncryptionKeyPairResponseModel, RotateUserKeysRequestModel,
            SecurityStateModel, SignatureKeyPairResponseModel, SyncResponseModel, UnlockMethod,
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
        BitwardenLegacyKeyBytes, EncString, Kdf, KeyConnectorKey, KeyStore,
        PublicKeyEncryptionAlgorithm, SymmetricCryptoKey, SymmetricKeyAlgorithm,
    };
    use bitwarden_encoding::B64;
    use bitwarden_sensitive_value::MasterPassword;
    use bitwarden_test::MemoryRepository;
    use bitwarden_vault::{Attachment, CipherId};

    use super::*;
    use crate::{UserCryptoManagementClientExt, key_rotation::data::tests::make_test_cipher};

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
        /// Whether the profile has another key than the user key, wrapped with
        /// [`server_key_connector_key`].
        key_connector_wraps_another_key: bool,
        /// The Key Connector URL of an organization in which the user is a member.
        key_connector_url: Option<String>,
        /// Whether another device upgraded the account to a V2 user key. The profile then has
        /// the V2 account cryptographic state, and the V2 user key wrapped with
        /// [`server_key_connector_key`].
        upgraded_to_v2: bool,
    }

    impl ServerAccount {
        fn new(unlock: AccountUnlock) -> Self {
            Self {
                unlock,
                has_emergency_access_grantee: false,
                has_key_pair: true,
                has_wrapped_user_key: !matches!(unlock, AccountUnlock::Tde),
                key_connector_wraps_another_key: false,
                key_connector_url: None,
                upgraded_to_v2: false,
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
        /// The user key, wrapped with [`server_key_connector_key`].
        key_connector_wrapped_user_key: String,
    }

    /// The Key Connector key that wraps the user key on the server.
    fn server_key_connector_key() -> KeyConnectorKey {
        KeyConnectorKey::try_from(&BitwardenLegacyKeyBytes::from(vec![7u8; 32]))
            .expect("the bytes are a Key Connector key")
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
        let key_connector_wrapped_user_key = server_key_connector_key()
            .encrypt_user_key(&user_key)
            .expect("the Key Connector key wraps the user key")
            .to_string();
        V1Keys {
            user_key,
            wrapped_private_key,
            public_key,
            master_key_wrapped_user_key,
            key_connector_wrapped_user_key,
        }
    }

    /// A V2 account cryptographic state, and its V2 user key wrapped with
    /// [`server_key_connector_key`].
    fn v2_account_keys() -> (PrivateKeysResponseModel, String) {
        let key_store = KeyStore::<KeySlotIds>::default();
        let mut ctx = key_store.context_mut();
        let (user_key, state) =
            WrappedAccountCryptographicState::make(&mut ctx).expect("the V2 state is made");
        let request = state
            .to_request_model(&user_key, &mut ctx)
            .expect("the V2 state converts to a request model");
        let public_key_encryption_key_pair = request
            .public_key_encryption_key_pair
            .expect("the V2 state has a public key encryption key pair");
        let signature_key_pair = request
            .signature_key_pair
            .expect("the V2 state has a signature key pair");
        let security_state = request
            .security_state
            .expect("the V2 state has a security state");
        let account_keys = PrivateKeysResponseModel {
            object: None,
            public_key_encryption_key_pair: Box::new(PublicKeyEncryptionKeyPairResponseModel {
                object: None,
                wrapped_private_key: public_key_encryption_key_pair.wrapped_private_key,
                public_key: public_key_encryption_key_pair.public_key,
                signed_public_key: public_key_encryption_key_pair.signed_public_key,
            }),
            signature_key_pair: Some(Box::new(SignatureKeyPairResponseModel {
                object: None,
                wrapped_signing_key: signature_key_pair.wrapped_signing_key,
                verifying_key: signature_key_pair.verifying_key,
            })),
            security_state: Some(Box::new(SecurityStateModel {
                security_state: security_state.security_state,
                security_version: security_state.security_version,
            })),
        };
        let key_connector_wrapped_user_key = server_key_connector_key()
            .wrap_user_key(user_key, &ctx)
            .expect("the Key Connector key wraps the V2 user key")
            .to_string();
        (account_keys, key_connector_wrapped_user_key)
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
        let (account_keys, v2_key_connector_wrapped_user_key) = if account.upgraded_to_v2 {
            let (account_keys, key_connector_wrapped_user_key) = v2_account_keys();
            (account_keys, Some(key_connector_wrapped_user_key))
        } else {
            let account_keys = PrivateKeysResponseModel {
                object: None,
                signature_key_pair: None,
                public_key_encryption_key_pair: Box::new(PublicKeyEncryptionKeyPairResponseModel {
                    object: None,
                    wrapped_private_key: Some(keys.wrapped_private_key.clone()),
                    public_key: Some(keys.public_key.clone()),
                    signed_public_key: None,
                }),
                security_state: None,
            };
            (account_keys, None)
        };
        let sync = SyncResponseModel {
            profile: Some(Box::new(ProfileResponseModel {
                account_keys: Some(Box::new(account_keys)),
                uses_key_connector: Some(matches!(account.unlock, AccountUnlock::KeyConnector)),
                key: account.has_wrapped_user_key.then(|| match account.unlock {
                    AccountUnlock::KeyConnector if account.key_connector_wraps_another_key => {
                        server_key_connector_key()
                            .encrypt_user_key(&SymmetricCryptoKey::make(
                                SymmetricKeyAlgorithm::Aes256CbcHmac,
                            ))
                            .expect("the Key Connector key wraps the other key")
                            .to_string()
                    }
                    AccountUnlock::KeyConnector => v2_key_connector_wrapped_user_key
                        .unwrap_or_else(|| keys.key_connector_wrapped_user_key.clone()),
                    AccountUnlock::MasterPassword | AccountUnlock::Tde => {
                        keys.master_key_wrapped_user_key.clone()
                    }
                }),
                organizations: account.key_connector_url.as_ref().map(|key_connector_url| {
                    vec![ProfileOrganizationResponseModel {
                        r#type: Some(OrganizationUserType::User),
                        key_connector_enabled: Some(true),
                        key_connector_url: Some(key_connector_url.clone()),
                        ..ProfileOrganizationResponseModel::default()
                    }]
                }),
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
        let key_connector = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&key_connector)
            .await;
        let (client, rotation_requests) = client(ServerAccount {
            key_connector_url: Some(key_connector.uri()),
            ..ServerAccount::new(AccountUnlock::KeyConnector)
        })
        .await;
        let key_connector_key = server_key_connector_key();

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

    /// A Key Connector server that returns `key_connector_key` for the user.
    async fn key_connector(key_connector_key: KeyConnectorKey) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/user-keys"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "key": B64::from(key_connector_key).to_string() }),
            ))
            .expect(1)
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn test_upgrade_of_a_key_connector_account_without_a_stored_key_connector_key_wraps_the_new_user_key_with_the_key_connector_key_from_key_connector()
     {
        let key_connector = key_connector(server_key_connector_key()).await;
        let (client, rotation_requests) = client(ServerAccount {
            key_connector_url: Some(key_connector.uri()),
            ..ServerAccount::new(AccountUnlock::KeyConnector)
        })
        .await;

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
            server_key_connector_key()
                .decrypt_user_key(wrapped_user_key)
                .expect("the Key Connector key unwraps the new user key"),
            new_user_key
        );
    }

    #[tokio::test]
    async fn test_upgrade_of_a_key_connector_account_whose_key_connector_key_from_key_connector_unwraps_another_key_does_not_rotate()
     {
        let key_connector = key_connector(server_key_connector_key()).await;
        let (client, rotation_requests) = client(ServerAccount {
            key_connector_wraps_another_key: true,
            key_connector_url: Some(key_connector.uri()),
            ..ServerAccount::new(AccountUnlock::KeyConnector)
        })
        .await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings::default())
            .await
            .expect("the upgrade does not fail");

        assert_eq!(
            outcome,
            UserEncryptionV2UpgradeOutcome::FetchedKeyConnectorKeyMismatch
        );
        assert!(user_key_is_v1(&client));
        assert!(sent_requests(&rotation_requests).is_empty());
    }

    #[tokio::test]
    async fn test_upgrade_of_a_key_connector_account_that_another_device_upgraded_is_already_upgraded_without_a_request_to_key_connector()
     {
        let key_connector = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&key_connector)
            .await;
        let (client, rotation_requests) = client(ServerAccount {
            key_connector_url: Some(key_connector.uri()),
            upgraded_to_v2: true,
            ..ServerAccount::new(AccountUnlock::KeyConnector)
        })
        .await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings::default())
            .await
            .expect("the upgrade does not fail");

        assert_eq!(outcome, UserEncryptionV2UpgradeOutcome::AlreadyUpgraded);
        assert!(user_key_is_v1(&client));
        assert!(sent_requests(&rotation_requests).is_empty());
    }

    #[tokio::test]
    async fn test_upgrade_of_a_key_connector_account_with_emergency_access_grantees_does_not_rotate_without_a_request_to_key_connector()
     {
        let key_connector = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&key_connector)
            .await;
        let (client, rotation_requests) = client(ServerAccount {
            has_emergency_access_grantee: true,
            key_connector_url: Some(key_connector.uri()),
            ..ServerAccount::new(AccountUnlock::KeyConnector)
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
    async fn test_upgrade_of_a_key_connector_account_whose_key_connector_fails_does_not_rotate() {
        let key_connector = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/user-keys"))
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(1)
            .mount(&key_connector)
            .await;
        let (client, rotation_requests) = client(ServerAccount {
            key_connector_url: Some(key_connector.uri()),
            ..ServerAccount::new(AccountUnlock::KeyConnector)
        })
        .await;

        let result = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings::default())
            .await;

        assert!(matches!(
            result,
            Err(UserEncryptionV2UpgradeError::KeyConnectorKey)
        ));
        assert!(user_key_is_v1(&client));
        assert!(sent_requests(&rotation_requests).is_empty());
    }

    #[tokio::test]
    async fn test_upgrade_of_a_key_connector_account_without_a_stored_key_connector_key_or_a_managing_organization_needs_the_key_connector_key()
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
    async fn test_upgrade_of_a_key_connector_account_with_an_outdated_stored_key_connector_key_does_not_rotate()
     {
        let (client, rotation_requests) =
            client(ServerAccount::new(AccountUnlock::KeyConnector)).await;

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&LocalAccountSettings {
                master_password: None,
                key_connector_key: Some(KeyConnectorKey::make()),
            })
            .await
            .expect("the upgrade does not fail");

        assert_eq!(
            outcome,
            UserEncryptionV2UpgradeOutcome::KeyConnectorKeyOutdated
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

    fn kdf() -> Kdf {
        Kdf::PBKDF2 {
            iterations: NonZeroU32::new(KDF_ITERATIONS).expect("the iterations are not zero"),
        }
    }

    fn stored_master_password(master_password: &str) -> LocalAccountSettings {
        LocalAccountSettings {
            master_password: Some(MasterPassword::from(master_password)),
            ..LocalAccountSettings::default()
        }
    }

    /// The master password that wraps the user key in the local master password unlock data.
    const LOCAL_MASTER_PASSWORD: &str = "local master password";

    /// An unlocked client with a V1 user key, the force-upgrade-v2-encryption flag, and the state
    /// bridge, whose API mock fails any request. The local master password unlock data wraps the
    /// user key with [`LOCAL_MASTER_PASSWORD`].
    async fn local_account_client() -> Client {
        let client = client_without_requests().await;
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        let master_password_unlock = {
            let mut ctx = client.internal.get_key_store().context_mut();
            #[allow(deprecated)]
            ctx.set_symmetric_key(
                SymmetricKeySlotId::User,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            )
            .expect("the context is mutable");
            MasterPasswordUnlockData::derive(
                LOCAL_MASTER_PASSWORD,
                &kdf(),
                SALT,
                SymmetricKeySlotId::User,
                &ctx,
            )
            .expect("the master password wraps the user key")
        };
        client
            .km_state_bridge()
            .set_masterpassword_unlock_data(&master_password_unlock)
            .await;
        client
    }

    #[tokio::test]
    async fn test_check_with_the_current_stored_master_password_allows_the_upgrade() {
        let client = local_account_client().await;

        let outcome = client
            .user_crypto_management()
            .check_user_encryption_v2_upgrade(&stored_master_password(LOCAL_MASTER_PASSWORD))
            .await
            .expect("the check does not fail");

        assert_eq!(outcome, None);
    }

    #[tokio::test]
    async fn test_check_without_a_stored_master_password_needs_the_master_password() {
        let client = local_account_client().await;

        let outcome = client
            .user_crypto_management()
            .check_user_encryption_v2_upgrade(&LocalAccountSettings::default())
            .await
            .expect("the check does not fail");

        assert_eq!(
            outcome,
            Some(UserEncryptionV2UpgradeOutcome::NeedsMasterPassword)
        );
    }

    #[tokio::test]
    async fn test_check_with_an_outdated_stored_master_password_is_master_password_outdated() {
        let client = local_account_client().await;

        let outcome = client
            .user_crypto_management()
            .check_user_encryption_v2_upgrade(&stored_master_password("outdated master password"))
            .await
            .expect("the check does not fail");

        assert_eq!(
            outcome,
            Some(UserEncryptionV2UpgradeOutcome::MasterPasswordOutdated)
        );
    }

    #[tokio::test]
    async fn test_check_with_a_local_v2_account_cryptographic_state_is_already_upgraded() {
        let client = local_account_client().await;
        let v2_account_cryptographic_state = {
            let key_store = KeyStore::<KeySlotIds>::default();
            let (_, state) = WrappedAccountCryptographicState::make(&mut key_store.context_mut())
                .expect("the V2 account cryptographic state is created");
            state
        };
        client
            .km_state_bridge()
            .set_account_cryptographic_state(&v2_account_cryptographic_state)
            .await;

        let outcome = client
            .user_crypto_management()
            .check_user_encryption_v2_upgrade(&stored_master_password(LOCAL_MASTER_PASSWORD))
            .await
            .expect("the check does not fail");

        assert_eq!(
            outcome,
            Some(UserEncryptionV2UpgradeOutcome::AlreadyUpgraded)
        );
    }

    #[tokio::test]
    async fn test_check_with_a_local_attachment_without_an_attachment_key_has_old_attachments() {
        let client = local_account_client().await;
        let cipher_id = CipherId::new_v4();
        let cipher = Cipher {
            id: Some(cipher_id),
            ..make_test_cipher(Some(vec![Attachment {
                id: Some("attachment".to_string()),
                url: None,
                size: None,
                size_name: None,
                file_name: None,
                key: None,
            }]))
        };
        let repository = MemoryRepository::<Cipher>::default();
        repository
            .set(cipher_id, cipher)
            .await
            .expect("the repository stores the cipher");
        client
            .platform()
            .state()
            .register_client_managed(Arc::new(repository));

        let outcome = client
            .user_crypto_management()
            .check_user_encryption_v2_upgrade(&stored_master_password(LOCAL_MASTER_PASSWORD))
            .await
            .expect("the check does not fail");

        assert_eq!(
            outcome,
            Some(UserEncryptionV2UpgradeOutcome::HasOldAttachments)
        );
    }

    #[tokio::test]
    async fn test_check_of_an_account_with_a_stored_key_connector_key_allows_the_upgrade() {
        let client = local_account_client().await;
        client
            .km_state_bridge()
            .clear_masterpassword_unlock_data()
            .await;

        let outcome = client
            .user_crypto_management()
            .check_user_encryption_v2_upgrade(&LocalAccountSettings {
                key_connector_key: Some(KeyConnectorKey::make()),
                ..LocalAccountSettings::default()
            })
            .await
            .expect("the check does not fail");

        assert_eq!(outcome, None);
    }

    #[tokio::test]
    async fn test_check_of_an_account_without_a_master_password_or_a_stored_key_connector_key_allows_the_tde_upgrade()
     {
        let client = local_account_client().await;
        client
            .km_state_bridge()
            .clear_masterpassword_unlock_data()
            .await;

        let outcome = client
            .user_crypto_management()
            .check_user_encryption_v2_upgrade(&LocalAccountSettings::default())
            .await
            .expect("the check does not fail");

        assert_eq!(outcome, None);
    }
}
