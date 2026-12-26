//! Mobile specific crypto operations
//!
//! This module contains temporary code for handling mobile specific cryptographic operations until
//! the SDK is fully implemented. When porting functionality from `client` the mobile clients should
//! be updated to consume the regular code paths and in this module should eventually disappear.

#[cfg(any(feature = "uniffi", feature = "wasm"))]
mod reinit_user_crypto;
use std::collections::HashMap;

use bitwarden_api_api::models::AccountKeysRequestModel;
use bitwarden_crypto::{
    CryptoError, DeviceKey, EncString, Kdf, KeyConnectorKey, KeyDecryptable, KeyEncryptable,
    MasterKey, PrimitiveEncryptable, PublicKey, RotateableKeySet, SymmetricCryptoKey,
    TrustDeviceResponse, UnsignedSharedKey, UnsignedSharedKeyNamespace,
    derive_symmetric_key_from_prf,
    safe::{
        PasswordProtectedKeyEnvelope, PasswordProtectedKeyEnvelopeError,
        PasswordProtectedKeyEnvelopeNamespace,
    },
};
use bitwarden_encoding::B64;
use bitwarden_error::bitwarden_error;
#[cfg(any(feature = "uniffi", feature = "wasm"))]
pub(super) use reinit_user_crypto::reinit_user_crypto;
#[cfg(any(feature = "uniffi", feature = "wasm"))]
pub use reinit_user_crypto::{ReinitUserCryptoError, ReinitUserCryptoRequest};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tracing::info;

#[cfg(feature = "wasm")]
use crate::key_management::wasm_unlock_state::{copy_user_key_to_state, get_user_key_from_state};
use crate::{
    Client, NotAuthenticatedError, OrganizationId, ProviderId, UserId, WrongPasswordError,
    client::{
        LoginMethod, UserLoginMethod,
        encryption_settings::EncryptionSettingsError,
        persisted_state::{ACCOUNT_CRYPTO_STATE, OrganizationSharedKey, ProviderSharedKey},
    },
    key_management::{
        MasterPasswordError, SymmetricKeySlotId, V2UpgradeToken,
        account_cryptographic_state::{
            AccountCryptographyInitializationError, WrappedAccountCryptographicState,
        },
        local_user_data_key_state::{
            get_local_user_data_key_from_state, initialize_local_user_data_key_into_state,
            migrate_local_user_data_key_for_user_key_upgrade,
        },
        master_password::{MasterPasswordAuthenticationData, MasterPasswordUnlockData},
        pin_lock_system::{PinLockSystem, UnlockError},
    },
};

/// Catch all error for mobile crypto operations.
#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Debug, thiserror::Error)]
pub enum CryptoClientError {
    #[error(transparent)]
    NotAuthenticated(#[from] NotAuthenticatedError),
    #[error(transparent)]
    Crypto(#[from] bitwarden_crypto::CryptoError),
    #[error("Invalid KDF settings")]
    InvalidKdfSettings,
    #[error(transparent)]
    PasswordProtectedKeyEnvelope(#[from] PasswordProtectedKeyEnvelopeError),
    #[error("Invalid PRF input")]
    InvalidPrfInput,
    #[error("Invalid upgrade token")]
    InvalidUpgradeToken,
    #[error("Upgrade token is required for V1 keys")]
    UpgradeTokenRequired,
    #[error("Invalid key type")]
    InvalidKeyType,
}

/// State used for initializing the user cryptographic state.
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct InitUserCryptoRequest {
    /// The user's ID.
    pub user_id: Option<UserId>,
    /// The user's KDF parameters, as received from the prelogin request
    pub kdf_params: Kdf,
    /// The user's email address
    pub email: String,
    /// The user's account cryptographic state, containing their signature and
    /// public-key-encryption keys, along with the signed security state, protected by the user key
    pub account_cryptographic_state: WrappedAccountCryptographicState,
    /// The method to decrypt the user's account symmetric key (user key)
    pub method: InitUserCryptoMethod,
    /// Optional V2 upgrade token for automatic key rotation from V1 to V2
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_token: Option<V2UpgradeToken>,
}

/// The crypto method used to initialize the user cryptographic state.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[bitwarden_ffi::wasm_record]
#[allow(clippy::large_enum_variant)]
pub enum InitUserCryptoMethod {
    /// Master Password Unlock
    MasterPasswordUnlock {
        /// The user's master password
        password: String,
        /// Contains the data needed to unlock with the master password
        master_password_unlock: MasterPasswordUnlockData,
    },
    /// Read the user-key directly from client-managed state
    /// Note: In contrast to [`InitUserCryptoMethod::DecryptedKey`], this does not update the state
    /// after initalizing
    #[cfg(feature = "wasm")]
    ClientManagedState {},
    /// Never lock and/or biometric unlock
    DecryptedKey {
        /// The user's decrypted encryption key, obtained using `get_user_encryption_key`
        decrypted_user_key: String,
    },
    /// PIN
    Pin {
        /// The user's PIN
        pin: String,
        /// The user's symmetric crypto key, encrypted with the PIN. Use `derive_pin_key` to obtain
        /// this.
        pin_protected_user_key: EncString,
    },
    /// PIN state, where the PIN envelope is stored in persistent client-managed state
    PinState {
        /// The user's PIN
        pin: String,
    },
    /// PIN Envelope
    PinEnvelope {
        /// The user's PIN
        pin: String,
        /// The user's symmetric crypto key, encrypted with the PIN-protected key envelope.
        pin_protected_user_key_envelope: PasswordProtectedKeyEnvelope,
    },
    /// Auth request
    AuthRequest {
        /// Private Key generated by the `crate::auth::new_auth_request`.
        request_private_key: B64,
        /// User Key protected by the public key of the auth request.
        protected_user_key: UnsignedSharedKey,
    },
    /// Device Key
    DeviceKey {
        /// The device's DeviceKey
        device_key: String,
        /// The Device Private Key
        protected_device_private_key: EncString,
        /// The user's symmetric crypto key, encrypted with the Device Key.
        device_protected_user_key: UnsignedSharedKey,
    },
    /// Key connector
    KeyConnector {
        /// Base64 encoded master key, retrieved from the key connector.
        master_key: B64,
        /// The user's encrypted symmetric crypto key
        user_key: EncString,
    },
    /// In contrast to key-connector, this does all of the connection with key-connector in the sdk
    KeyConnectorUrl {
        /// The url to retrieve the key-connector-key from
        url: String,
        /// The encrypted user key, encrypted with the key connector key retrieved from the url
        key_connector_key_wrapped_user_key: EncString,
    },
}

/// Initialize the user's cryptographic state.
#[bitwarden_logging::instrument(err)]
pub(super) async fn initialize_user_crypto(
    client: &Client,
    req: InitUserCryptoRequest,
) -> Result<(), EncryptionSettingsError> {
    use bitwarden_crypto::{DeviceKey, PinKey};

    use crate::auth::auth_request_decrypt_user_key;

    if let Some(user_id) = req.user_id {
        client.internal.init_user_id(user_id).await?;
    }

    tracing::Span::current().record(
        "user_id",
        client.internal.get_user_id().map(|id| id.to_string()),
    );

    let account_crypto_state = req.account_cryptographic_state.to_owned();

    #[cfg(feature = "wasm")]
    let should_copy_user_key = matches!(
        req.method,
        InitUserCryptoMethod::MasterPasswordUnlock { .. }
            | InitUserCryptoMethod::DecryptedKey { .. }
            | InitUserCryptoMethod::PinEnvelope { .. }
            | InitUserCryptoMethod::PinState { .. }
            | InitUserCryptoMethod::KeyConnectorUrl { .. }
            | InitUserCryptoMethod::AuthRequest { .. }
            | InitUserCryptoMethod::ClientManagedState { .. }
    );

    // Cloned, so the unlock handlers receive the method after the unlock.
    match req.method.clone() {
        InitUserCryptoMethod::MasterPasswordUnlock {
            password,
            master_password_unlock,
        } => {
            client
                .internal
                .initialize_user_crypto_master_password_unlock(
                    password,
                    master_password_unlock,
                    account_crypto_state,
                    &req.upgrade_token,
                )?;
        }
        #[cfg(feature = "wasm")]
        InitUserCryptoMethod::ClientManagedState {} => {
            let user_key = get_user_key_from_state(client)
                .await
                .map_err(|_| EncryptionSettingsError::UserKeyStateRetrievalFailed)?;
            client.internal.initialize_user_crypto_decrypted_key(
                user_key,
                account_crypto_state,
                &req.upgrade_token,
            )?;
        }
        InitUserCryptoMethod::DecryptedKey { decrypted_user_key } => {
            let user_key = SymmetricCryptoKey::try_from(decrypted_user_key)?;
            client.internal.initialize_user_crypto_decrypted_key(
                user_key,
                account_crypto_state,
                &req.upgrade_token,
            )?;
        }
        InitUserCryptoMethod::Pin {
            pin,
            pin_protected_user_key,
        } => {
            let pin_key = PinKey::derive(pin.as_bytes(), req.email.as_bytes(), &req.kdf_params)?;
            client.internal.initialize_user_crypto_pin(
                pin_key,
                pin_protected_user_key,
                account_crypto_state,
                &req.upgrade_token,
            )?;
        }
        InitUserCryptoMethod::PinEnvelope {
            pin,
            pin_protected_user_key_envelope,
        } => {
            client.internal.initialize_user_crypto_pin_envelope(
                pin,
                pin_protected_user_key_envelope,
                account_crypto_state,
                &req.upgrade_token,
            )?;
        }
        InitUserCryptoMethod::PinState { pin } => {
            PinLockSystem::with_client(client)
                .unlock(pin.as_str())
                .await
                .map_err(|err| match err {
                    UnlockError::PinWrong => EncryptionSettingsError::WrongPin,
                    UnlockError::NoPinSet => EncryptionSettingsError::PinUnlockNotAvailable,
                    UnlockError::InternalError => EncryptionSettingsError::CryptoInitialization,
                })?;
            // Note: PinLockSystem sets the user-key to state, and this section is reading it from
            // state, then re-setting it via `initialize_user_crypto_decrypted_key`.
            // This is not ideal and should be refactored in the future.
            #[allow(deprecated)]
            let user_key = client
                .internal
                .get_key_store()
                .context()
                .dangerous_get_symmetric_key(SymmetricKeySlotId::User)?
                .to_owned();
            // Otherwise the initialize will fail with a double init error.
            client
                .internal
                .get_key_store()
                .context_mut()
                .drop_symmetric_key(SymmetricKeySlotId::User)?;

            client.internal.initialize_user_crypto_decrypted_key(
                user_key,
                account_crypto_state,
                &req.upgrade_token,
            )?;
        }
        InitUserCryptoMethod::AuthRequest {
            request_private_key,
            protected_user_key,
        } => {
            let user_key = auth_request_decrypt_user_key(request_private_key, protected_user_key)?;
            client.internal.initialize_user_crypto_decrypted_key(
                user_key,
                account_crypto_state,
                &req.upgrade_token,
            )?;
        }
        InitUserCryptoMethod::DeviceKey {
            device_key,
            protected_device_private_key,
            device_protected_user_key,
        } => {
            let device_key = DeviceKey::try_from(device_key)?;
            let user_key = device_key
                .decrypt_user_key(protected_device_private_key, device_protected_user_key)?;

            client.internal.initialize_user_crypto_decrypted_key(
                user_key,
                account_crypto_state,
                &req.upgrade_token,
            )?;
        }
        InitUserCryptoMethod::KeyConnector {
            master_key,
            user_key,
        } => {
            let bytes = master_key.into_bytes();
            let master_key = MasterKey::try_from(bytes)?;

            client.internal.initialize_user_crypto_key_connector_key(
                master_key,
                user_key,
                account_crypto_state,
                &req.upgrade_token,
            )?;
        }
        InitUserCryptoMethod::KeyConnectorUrl {
            url,
            key_connector_key_wrapped_user_key,
        } => {
            let api_client = client.internal.get_key_connector_client(url);
            let key_connector_key_response = api_client
                .user_keys_api()
                .get_user_key()
                .await
                .map_err(|_| EncryptionSettingsError::KeyConnectorRetrievalFailed)?;
            let key_connector_key = KeyConnectorKey::try_from(key_connector_key_response)?;
            let user_key =
                key_connector_key.decrypt_user_key(key_connector_key_wrapped_user_key)?;
            client.internal.initialize_user_crypto_decrypted_key(
                user_key,
                account_crypto_state,
                &req.upgrade_token,
            )?;
        }
    }

    #[cfg(feature = "wasm")]
    if should_copy_user_key {
        copy_user_key_to_state(client)
            .await
            .map_err(|_| EncryptionSettingsError::UserKeyStateUpdateFailed)?;
    }

    on_unlock_handler(client, Some(&req.method)).await?;

    client
        .internal
        .set_login_method(LoginMethod::User(UserLoginMethod::Username {
            client_id: "".to_string(),
            email: req.email,
            kdf: req.kdf_params,
        }))
        .await;

    let _ = client
        .internal
        .state_registry
        .value::<ACCOUNT_CRYPTO_STATE>()
        .set(req.account_cryptographic_state)
        .await;

    info!("User crypto initialized successfully");

    Ok(())
}

/// Represents the request to initialize the user's organizational cryptographic state.
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct InitOrgCryptoRequest {
    /// The encryption keys for all the organizations the user is a part of
    pub organization_keys: HashMap<OrganizationId, UnsignedSharedKey>,
    /// The encryption keys for all the providers the user is a member of.
    ///
    /// - `None`: the provider keys are left untouched.
    /// - `Some(keys)`: replaces all provider keys, so an empty map clears them.
    #[serde(default)]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub provider_keys: Option<HashMap<ProviderId, UnsignedSharedKey>>,
}

/// Initialize the user's organizational and provider cryptographic state.
pub(super) async fn initialize_org_crypto(
    client: &Client,
    req: InitOrgCryptoRequest,
) -> Result<(), EncryptionSettingsError> {
    let organization_keys: Vec<_> = req.organization_keys.into_iter().collect();
    let provider_keys: Option<Vec<_>> = req.provider_keys.map(|keys| keys.into_iter().collect());
    client
        .internal
        .initialize_org_crypto(organization_keys.clone(), provider_keys.clone())?;

    // Persist org keys for rehydration
    if let Ok(repo) = client
        .internal
        .state_registry
        .get::<OrganizationSharedKey>()
    {
        for (org_id, key) in organization_keys {
            if let Err(e) = repo
                .set(org_id, OrganizationSharedKey { org_id, key })
                .await
            {
                tracing::warn!("Failed to persist org key for {org_id}: {e}");
            }
        }
    }

    // Persist provider keys for rehydration. Replace all of them so that providers the user is no
    // longer a member of are dropped.
    if let Some(provider_keys) = provider_keys
        && let Ok(repo) = client.internal.state_registry.get::<ProviderSharedKey>()
    {
        let items = provider_keys
            .into_iter()
            .map(|(provider_id, key)| (provider_id, ProviderSharedKey { provider_id, key }))
            .collect();
        if let Err(e) = repo.replace_all(items).await {
            tracing::warn!("Failed to persist provider keys: {e}");
        }
    }

    Ok(())
}

pub(super) async fn get_user_encryption_key(client: &Client) -> Result<B64, CryptoClientError> {
    let key_store = client.internal.get_key_store();
    let ctx = key_store.context();
    // This is needed because the clients need access to the user encryption key
    // in order to set side-effects such as biometrics, and never-lock
    #[allow(deprecated)]
    let user_key = ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)?;

    Ok(user_key.to_base64())
}

/// Response from the `update_kdf` function
///
/// Note: This is deprecated and will be removed after key-connector fully uses sdk
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct UpdateKdfResponse {
    /// The authentication data for the new KDF setting
    master_password_authentication_data: MasterPasswordAuthenticationData,
    /// The unlock data for the new KDF setting
    master_password_unlock_data: MasterPasswordUnlockData,
    /// The authentication data for the KDF setting prior to the change
    old_master_password_authentication_data: MasterPasswordAuthenticationData,
}

// Note: This is deprecated and will be removed after key-connector fully uses sdk
pub(super) async fn make_update_kdf(
    client: &Client,
    password: &str,
    new_kdf: &Kdf,
) -> Result<UpdateKdfResponse, CryptoClientError> {
    let login_method = client
        .internal
        .get_login_method()
        .await
        .ok_or(NotAuthenticatedError)?;
    let email = match login_method {
        UserLoginMethod::Username { email, .. } | UserLoginMethod::ApiKey { email, .. } => email,
    };

    let old_authentication_data = MasterPasswordAuthenticationData::derive(
        password,
        &client
            .internal
            .get_kdf()
            .await
            .map_err(|_| NotAuthenticatedError)?,
        &email,
    )
    .map_err(|_| CryptoClientError::InvalidKdfSettings)?;

    let key_store = client.internal.get_key_store();
    let ctx = key_store.context();

    let authentication_data = MasterPasswordAuthenticationData::derive(password, new_kdf, &email)
        .map_err(|_| CryptoClientError::InvalidKdfSettings)?;
    let unlock_data =
        MasterPasswordUnlockData::derive(password, new_kdf, &email, SymmetricKeySlotId::User, &ctx)
            .map_err(|_| CryptoClientError::InvalidKdfSettings)?;

    Ok(UpdateKdfResponse {
        master_password_authentication_data: authentication_data,
        master_password_unlock_data: unlock_data,
        old_master_password_authentication_data: old_authentication_data,
    })
}

/// Response from the `make_update_password` function
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct UpdatePasswordResponse {
    /// Hash of the new password
    password_hash: B64,
    /// User key, encrypted with the new password
    new_key: EncString,
}

pub(super) async fn make_update_password(
    client: &Client,
    new_password: String,
) -> Result<UpdatePasswordResponse, CryptoClientError> {
    let login_method = client
        .internal
        .get_login_method()
        .await
        .ok_or(NotAuthenticatedError)?;

    let key_store = client.internal.get_key_store();
    let ctx = key_store.context();
    // FIXME: [PM-18099] Once MasterKey deals with KeySlotIds, this should be updated
    #[allow(deprecated)]
    let user_key = ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)?;

    // Derive a new master key from password
    let new_master_key = match login_method {
        UserLoginMethod::Username { email, kdf, .. }
        | UserLoginMethod::ApiKey { email, kdf, .. } => {
            MasterKey::derive(&new_password, &email, &kdf)?
        }
    };

    let new_key = new_master_key.encrypt_user_key(user_key)?;

    let password_hash = new_master_key.derive_master_key_hash(
        new_password.as_bytes(),
        bitwarden_crypto::HashPurpose::ServerAuthorization,
    );

    Ok(UpdatePasswordResponse {
        password_hash,
        new_key,
    })
}

/// Request for deriving a pin protected user key
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct EnrollPinResponse {
    /// [UserKey][bitwarden_crypto::UserKey] protected by PIN
    pub pin_protected_user_key_envelope: PasswordProtectedKeyEnvelope,
    /// PIN protected by [UserKey][bitwarden_crypto::UserKey]
    pub user_key_encrypted_pin: EncString,
}

pub(super) fn enroll_pin(
    client: &Client,
    pin: String,
) -> Result<EnrollPinResponse, CryptoClientError> {
    let key_store = client.internal.get_key_store();
    let mut ctx = key_store.context_mut();

    let key_envelope = PasswordProtectedKeyEnvelope::seal(
        SymmetricKeySlotId::User,
        &pin,
        PasswordProtectedKeyEnvelopeNamespace::PinUnlock,
        &ctx,
    )?;
    let encrypted_pin = pin.encrypt(&mut ctx, SymmetricKeySlotId::User)?;
    Ok(EnrollPinResponse {
        pin_protected_user_key_envelope: key_envelope,
        user_key_encrypted_pin: encrypted_pin,
    })
}

/// Request for deriving a pin protected user key
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct DerivePinKeyResponse {
    /// [UserKey][bitwarden_crypto::UserKey] protected by PIN
    pin_protected_user_key: EncString,
    /// PIN protected by [UserKey][bitwarden_crypto::UserKey]
    encrypted_pin: EncString,
}

pub(super) async fn derive_pin_key(
    client: &Client,
    pin: String,
) -> Result<DerivePinKeyResponse, CryptoClientError> {
    let login_method = client
        .internal
        .get_login_method()
        .await
        .ok_or(NotAuthenticatedError)?;

    let key_store = client.internal.get_key_store();
    let ctx = key_store.context();
    // FIXME: [PM-18099] Once PinKey deals with KeySlotIds, this should be updated
    #[allow(deprecated)]
    let user_key = ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)?;

    let pin_protected_user_key = derive_pin_protected_user_key(&pin, &login_method, user_key)?;

    Ok(DerivePinKeyResponse {
        pin_protected_user_key,
        encrypted_pin: pin.encrypt_with_key(user_key)?,
    })
}

pub(super) async fn derive_pin_user_key(
    client: &Client,
    encrypted_pin: EncString,
) -> Result<EncString, CryptoClientError> {
    let login_method = client
        .internal
        .get_login_method()
        .await
        .ok_or(NotAuthenticatedError)?;

    let key_store = client.internal.get_key_store();
    let ctx = key_store.context();
    // FIXME: [PM-18099] Once PinKey deals with KeySlotIds, this should be updated
    #[allow(deprecated)]
    let user_key = ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)?;

    let pin: String = encrypted_pin.decrypt_with_key(user_key)?;

    derive_pin_protected_user_key(&pin, &login_method, user_key)
}

fn derive_pin_protected_user_key(
    pin: &str,
    login_method: &UserLoginMethod,
    user_key: &SymmetricCryptoKey,
) -> Result<EncString, CryptoClientError> {
    use bitwarden_crypto::PinKey;

    let derived_key = match login_method {
        UserLoginMethod::Username { email, kdf, .. }
        | UserLoginMethod::ApiKey { email, kdf, .. } => {
            PinKey::derive(pin.as_bytes(), email.as_bytes(), kdf)?
        }
    };

    Ok(derived_key.encrypt_user_key(user_key)?)
}

pub(super) fn make_prf_user_key_set(
    client: &Client,
    prf: B64,
) -> Result<RotateableKeySet, CryptoClientError> {
    let prf_key = derive_symmetric_key_from_prf(prf.as_bytes())
        .map_err(|_| CryptoClientError::InvalidPrfInput)?;
    let ctx = client.internal.get_key_store().context();
    let key_set = RotateableKeySet::new(&ctx, &prf_key, SymmetricKeySlotId::User)?;
    Ok(key_set)
}

#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Debug, thiserror::Error)]
pub enum EnrollAdminPasswordResetError {
    #[error(transparent)]
    Crypto(#[from] bitwarden_crypto::CryptoError),
}

pub(super) fn enroll_admin_password_reset(
    client: &Client,
    public_key: B64,
) -> Result<UnsignedSharedKey, EnrollAdminPasswordResetError> {
    use bitwarden_crypto::PublicKey;

    let public_key = PublicKey::from_encoded(public_key.as_bytes())?;
    let key_store = client.internal.get_key_store();
    let ctx = key_store.context();

    Ok(UnsignedSharedKey::encapsulate(
        SymmetricKeySlotId::User,
        &public_key,
        UnsignedSharedKeyNamespace::AccountRecovery,
        &ctx,
    )?)
}

/// Request for migrating an account from password to key connector.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct DeriveKeyConnectorRequest {
    /// Encrypted user key, used to validate the master key
    pub user_key_encrypted: EncString,
    /// The user's master password
    pub password: String,
    /// The KDF parameters used to derive the master key
    pub kdf: Kdf,
    /// The user's email address
    pub email: String,
}

#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Debug, thiserror::Error)]
pub enum DeriveKeyConnectorError {
    #[error(transparent)]
    WrongPassword(#[from] WrongPasswordError),
    #[error(transparent)]
    Crypto(#[from] bitwarden_crypto::CryptoError),
}

/// Derive the master key for migrating to the key connector
pub(super) fn derive_key_connector(
    request: DeriveKeyConnectorRequest,
) -> Result<B64, DeriveKeyConnectorError> {
    let master_key = MasterKey::derive(&request.password, &request.email, &request.kdf)?;
    master_key
        .decrypt_user_key(request.user_key_encrypted)
        .map_err(|_| WrongPasswordError)?;

    Ok(master_key.to_base64())
}

/// The response from `make_user_tde_registration`.
pub struct MakeTdeRegistrationResponse {
    /// The account cryptographic state
    pub account_cryptographic_state: WrappedAccountCryptographicState,
    /// The user's user key
    pub user_key: SymmetricCryptoKey,
    /// The request model for the account cryptographic state (also called Account Keys)
    pub account_keys_request: AccountKeysRequestModel,
    /// The keys needed to set up TDE decryption
    pub trusted_device_keys: TrustDeviceResponse,
    /// The key needed for admin password reset
    pub reset_password_key: UnsignedSharedKey,
}

/// The response from `make_user_jit_master_password_registration`.
pub struct MakeJitMasterPasswordRegistrationResponse {
    /// The account cryptographic state
    pub account_cryptographic_state: WrappedAccountCryptographicState,
    /// The user's user key
    pub user_key: SymmetricCryptoKey,
    /// The master password unlock data
    pub master_password_authentication_data: MasterPasswordAuthenticationData,
    /// The master password unlock data
    pub master_password_unlock_data: MasterPasswordUnlockData,
    /// The request model for the account cryptographic state (also called Account Keys)
    pub account_keys_request: AccountKeysRequestModel,
    /// The key needed for admin password reset
    pub reset_password_key: UnsignedSharedKey,
}

/// Errors that can occur when making keys for account cryptography registration.
#[bitwarden_error(flat)]
#[derive(Debug, thiserror::Error)]
pub enum MakeKeysError {
    /// Failed to initialize account cryptography
    #[error("Failed to initialize account cryptography")]
    AccountCryptographyInitialization(AccountCryptographyInitializationError),
    /// Failed to derive master password
    #[error("Failed to derive master password")]
    MasterPasswordDerivation(MasterPasswordError),
    /// Failed to create request model
    #[error("Failed to make a request model")]
    RequestModelCreation,
    /// Generic crypto error
    #[error("Cryptography error: {0}")]
    Crypto(#[from] CryptoError),
}

/// Returns whether the `post-quantum-e2e-crypto-m1` flag is enabled.
pub(crate) async fn is_pq_flag_enabled(client: &Client) -> bool {
    client.flags().get().await.post_quantum_e2e_crypto_m1
}

/// Create the data needed to register for TDE (Trusted Device Enrollment)
pub(crate) fn make_user_tde_registration(
    client: &Client,
    org_public_key: B64,
    is_pq_flag_enabled: bool,
) -> Result<MakeTdeRegistrationResponse, MakeKeysError> {
    let mut ctx = client.internal.get_key_store().context_mut();
    let (user_key_id, wrapped_state) =
        WrappedAccountCryptographicState::make(&mut ctx, is_pq_flag_enabled)
            .map_err(MakeKeysError::AccountCryptographyInitialization)?;
    // TDE unlock method
    #[expect(deprecated)]
    let device_key = DeviceKey::trust_device(ctx.dangerous_get_symmetric_key(user_key_id)?)?;

    // Account recovery enrollment
    let public_key =
        PublicKey::from_encoded(org_public_key.as_bytes()).map_err(MakeKeysError::Crypto)?;
    let admin_reset = UnsignedSharedKey::encapsulate(
        user_key_id,
        &public_key,
        UnsignedSharedKeyNamespace::AccountRecovery,
        &ctx,
    )
    .map_err(MakeKeysError::Crypto)?;

    let cryptography_state_request_model = wrapped_state
        .to_request_model(&user_key_id, &mut ctx)
        .map_err(|_| MakeKeysError::RequestModelCreation)?;

    #[expect(deprecated)]
    Ok(MakeTdeRegistrationResponse {
        account_cryptographic_state: wrapped_state,
        user_key: ctx.dangerous_get_symmetric_key(user_key_id)?.to_owned(),
        account_keys_request: cryptography_state_request_model,
        trusted_device_keys: device_key,
        reset_password_key: admin_reset,
    })
}

/// The response from `make_user_key_connector_registration`.
pub struct MakeKeyConnectorRegistrationResponse {
    /// The account cryptographic state
    pub account_cryptographic_state: WrappedAccountCryptographicState,
    /// Encrypted user's user key, wrapped with the key connector key
    pub key_connector_key_wrapped_user_key: EncString,
    /// The user's user key
    pub user_key: SymmetricCryptoKey,
    /// The request model for the account cryptographic state (also called Account Keys)
    pub account_keys_request: AccountKeysRequestModel,
    /// The key connector key used for unlocking
    pub key_connector_key: KeyConnectorKey,
}

/// Create the data needed to register for Key Connector
pub(crate) fn make_user_key_connector_registration(
    client: &Client,
    is_pq_flag_enabled: bool,
) -> Result<MakeKeyConnectorRegistrationResponse, MakeKeysError> {
    let mut ctx = client.internal.get_key_store().context_mut();
    let (user_key_id, wrapped_state) =
        WrappedAccountCryptographicState::make(&mut ctx, is_pq_flag_enabled)
            .map_err(MakeKeysError::AccountCryptographyInitialization)?;
    #[expect(deprecated)]
    let user_key = ctx.dangerous_get_symmetric_key(user_key_id)?.to_owned();

    // Key Connector unlock method
    let key_connector_key = KeyConnectorKey::make();

    let wrapped_user_key = key_connector_key
        .encrypt_user_key(&user_key)
        .map_err(MakeKeysError::Crypto)?;

    let cryptography_state_request_model =
        wrapped_state
            .to_request_model(&user_key_id, &mut ctx)
            .map_err(MakeKeysError::AccountCryptographyInitialization)?;

    Ok(MakeKeyConnectorRegistrationResponse {
        account_cryptographic_state: wrapped_state,
        key_connector_key_wrapped_user_key: wrapped_user_key,
        user_key,
        account_keys_request: cryptography_state_request_model,
        key_connector_key,
    })
}

/// Ensures the [`SymmetricKeySlotId::LocalUserData`] key is loaded into the key store context.
///
/// On first call the key is generated (wrapping the user key with itself) and persisted to state.
/// Subsequent calls are idempotent: if the key already exists in state it is loaded as-is,
/// preserving any data that was previously encrypted with it (e.g. after a key rotation).
async fn initialize_user_local_data_key(client: &Client) -> Result<(), EncryptionSettingsError> {
    let user_id = client
        .internal
        .get_user_id()
        .ok_or(EncryptionSettingsError::LocalUserDataKeyInitFailed)?;

    migrate_local_user_data_key_for_user_key_upgrade(client, user_id)
        .await
        .map_err(|_| EncryptionSettingsError::LocalUserDataMigrationFailed)?;

    initialize_local_user_data_key_into_state(client, user_id)
        .await
        .map_err(|_| EncryptionSettingsError::LocalUserDataKeyInitFailed)?;

    let wrapped_key = get_local_user_data_key_from_state(client, user_id)
        .await
        .map_err(|_| EncryptionSettingsError::LocalUserDataKeyLoadFailed)?;
    let mut ctx = client.internal.get_key_store().context_mut();
    wrapped_key
        .unwrap_to_context(&mut ctx)
        .map_err(|_| EncryptionSettingsError::LocalUserDataKeyLoadFailed)
}

/// Runs the code needed post unlock used by `initialize_user_crypto` and `reinit_user_crypto`.
///
/// Both code paths leave the SDK in an unlocked state with the active user key in the key store,
/// and both need to ensure derived per-user state is consistent with that user key before clients
/// can use the session.
///
/// `method` is the method that `initialize_user_crypto` unlocked with, and `None` for
/// `reinit_user_crypto`.
async fn on_unlock_handler(
    client: &Client,
    method: Option<&InitUserCryptoMethod>,
) -> Result<(), EncryptionSettingsError> {
    initialize_user_local_data_key(client).await?;

    // A browser extension's background unlocks along with each open popup. Concurrent PIN
    // migrations race on the PIN state, and each envelope reseal runs a full KDF, so only one
    // client runs them.
    if client
        .internal
        .crypto_settings
        .perform_local_unlock_migrations()
    {
        PinLockSystem::on_unlock(&PinLockSystem::with_client(client)).await;
    }

    client
        .internal
        .unlock_handlers
        .run_handlers(client, method)
        .await;

    Ok(())
}

/// Create the data needed to register for JIT master password
pub(crate) fn make_user_jit_master_password_registration(
    client: &Client,
    master_password: String,
    salt: String,
    org_public_key: B64,
    is_pq_flag_enabled: bool,
) -> Result<MakeJitMasterPasswordRegistrationResponse, MakeKeysError> {
    let mut ctx = client.internal.get_key_store().context_mut();
    let (user_key_id, wrapped_state) =
        WrappedAccountCryptographicState::make(&mut ctx, is_pq_flag_enabled)
            .map_err(MakeKeysError::AccountCryptographyInitialization)?;

    let kdf = ctx.cipher_suite().default_kdf_for_new_account();

    #[expect(deprecated)]
    let user_key = ctx.dangerous_get_symmetric_key(user_key_id)?.to_owned();

    let master_password_unlock_data =
        MasterPasswordUnlockData::derive(&master_password, &kdf, &salt, user_key_id, &ctx)
            .map_err(MakeKeysError::MasterPasswordDerivation)?;

    let master_password_authentication_data =
        MasterPasswordAuthenticationData::derive(&master_password, &kdf, &salt)
            .map_err(MakeKeysError::MasterPasswordDerivation)?;

    let cryptography_state_request_model = wrapped_state
        .to_request_model(&user_key_id, &mut ctx)
        .map_err(|_| MakeKeysError::RequestModelCreation)?;

    // Account recovery enrollment
    let public_key =
        PublicKey::from_encoded(org_public_key.as_bytes()).map_err(MakeKeysError::Crypto)?;
    let admin_reset_key = UnsignedSharedKey::encapsulate(
        user_key_id,
        &public_key,
        UnsignedSharedKeyNamespace::AccountRecovery,
        &ctx,
    )
    .map_err(MakeKeysError::Crypto)?;

    Ok(MakeJitMasterPasswordRegistrationResponse {
        account_cryptographic_state: wrapped_state,
        user_key,
        master_password_unlock_data,
        master_password_authentication_data,
        account_keys_request: cryptography_state_request_model,
        reset_password_key: admin_reset_key,
    })
}

/// Response from `make_user_password_registration`
pub struct MakeUserMasterPasswordRegistrationResponse {
    /// The wrapped account cryptographic state
    pub account_cryptographic_state: WrappedAccountCryptographicState,
    /// The master password unlock data
    pub master_password_unlock_data: MasterPasswordUnlockData,
    /// The master password authentication data
    pub master_password_authentication_data: MasterPasswordAuthenticationData,
    /// The request model for account cryptographic key state
    pub account_keys_request: AccountKeysRequestModel,
    /// The user's user key
    pub user_key: SymmetricCryptoKey,
}

/// Creates cryptographic data needed for user master password registration
pub(crate) fn make_user_password_registration(
    client: &Client,
    master_password: String,
    salt: String,
    is_pq_flag_enabled: bool,
) -> Result<MakeUserMasterPasswordRegistrationResponse, MakeKeysError> {
    // make_user_v2_crypto_state() - Creates user key (XAES-256-GCM), RSA or composite ML-KEM key
    // pair, ML-DSA signing key pair, and signed security state
    let mut ctx = client.internal.get_key_store().context_mut();
    let (user_key_id, wrapped_state) =
        WrappedAccountCryptographicState::make(&mut ctx, is_pq_flag_enabled)
            .map_err(MakeKeysError::AccountCryptographyInitialization)?;

    let kdf = ctx.cipher_suite().default_kdf_for_new_account();

    #[expect(deprecated)]
    let user_key = ctx.dangerous_get_symmetric_key(user_key_id)?.to_owned();

    let master_password_unlock_data =
        MasterPasswordUnlockData::derive(&master_password, &kdf, &salt, user_key_id, &ctx)
            .map_err(MakeKeysError::MasterPasswordDerivation)?;

    let master_password_authentication_data =
        MasterPasswordAuthenticationData::derive(&master_password, &kdf, &salt)
            .map_err(MakeKeysError::MasterPasswordDerivation)?;

    let account_keys_request = wrapped_state
        .to_request_model(&user_key_id, &mut ctx)
        .map_err(|_| MakeKeysError::RequestModelCreation)?;

    Ok(MakeUserMasterPasswordRegistrationResponse {
        account_cryptographic_state: wrapped_state,
        master_password_unlock_data,
        master_password_authentication_data,
        account_keys_request,
        user_key,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        num::NonZeroU32,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use bitwarden_crypto::{
        Decryptable, KeyStore, Pkcs8PrivateKeyBytes, PrivateKey, PublicKeyEncryptionAlgorithm,
        SymmetricKeyAlgorithm,
    };

    use super::*;
    use crate::{
        Client,
        client::test_accounts::{test_bitwarden_com_account, test_bitwarden_com_account_v2},
        key_management::{
            KeySlotIds, PrivateKeySlotId, UnlockHandler, V2UpgradeToken,
            state_bridge::test_support::InMemoryStateBridge,
        },
    };

    const TEST_VECTOR_USER_KEY_V2_B64: &str = "pQEEAlCxZkKFDpp70P5mWPmOjf3xAzoAARF5BIQDBAUGIFggCFcd6XLISUfLaITyU9yimrYHacdS5XhBayO2663jdSUB";
    const TEST_VECTOR_PRIVATE_KEY_V2: &str = "7.g1gdowE6AAEReQMZARwEULFmQoUOmnvQ/mZY+Y6N/fGhBVgYe16rmgYXX3Orgo6y5U5Z8eb+JHTGfcivWQTR+1rVWtHJhEm8G/AtE78Ud3S8qxZmstUKhC5u9xgPvx2e8Fe8QL80Dv0WoEsy0XEb+5EFd8xDlu7OBuCVv2MaoJ/XzAkbpn9IT1vMCPhvRuaktIWMNrQgJ1jnmqjTGObftA02sHnj938tLRNfilw8ln/PBO2GBZQVzTUYfnc+mBeedGyZAxhSxyUwtFB8h3HC/t9BGtLT/bm83Df8rwTc+rGFL5r+T6vczQ+6hvF6kKpUb37XwgLEDsc+J4UTb+4zHaDcTioOYq6Hki8PrsN9PWL57nkhRMi3fKgfz8GDtY+pjp7D9HYV6OMuveSK9l+h16enJwiFDy6XEx+eth4aHPT5hybnOfTWbkEIhUmPD3K2JKvUUxeL9Z6e1EtSylVitO4Lit485KYaY8VASW4MnAzPOUQVwZ4jowHr5X8g0jVtHiLeUuOwDGcqjO/q6//tkiCwjW/W79jk4eqMtqPbOl0XelYVmM4KZCslPZ+2IYS56g/gl8Q2Oj9UGq7QJCsZvV9rBNa4wS3uC9atoWWRqO2PTWkVTurakkK3Fc9VP2bC1lJaWoWVjYpyJJVZh77ktpD3VrFdrT62+de0iaWUAtAr/1ALToNzoTYu3ihyGb6FZMN//XLTKk8GhZGVCluEDClHnziBxCX7Qg/0HRiU7EjsYGhpFnmG2XkvZQb9Pds8gucTbmbUeVfjXZ/IOLm16G/tdit2VIf80zcsvhgxTYys4Cm12N+62fM3aT5L9lqWvBYOMDksy00/3uLPzWbLFWbKItaC1c+bceGS7UDrLim6Pm/Voo2jXCi6EHpXX2/THrJybRDwqmQi7UVWXR3aPx//q9busEXxRyeu0m4lq2AjhQWhOvfPjpJzNX1hRE9Bu7UKYJhUF6DAsXFFKpob0LoARpcjGLFLcO61yV6He2nQFAa+ULXxhrKbISzqO3Q2xMs2p3jQ4Ctm0T+03w9Y5/Yf1qNKaL6AayA2nf0thYgh+OHNEnnkFwvBnTyB5B32E+/cUy7bb3329Pz7h+ruLo5IhGZM5GiEjF4vOSZmZJZ1t2eR4U7oxX0VTpwFPPBUQ3O7A5C2l0g/pGCFda4QlgR5qRA09kaAd9VBSJbQABGH0zWlXNPAjPQ6M9CxxTv9lM/72RSzTvnJqjQNpWGQjYuTi++EN5QZ37Nmlcw9eSa6X1C97ADndWV46dlFowUUDXiczi+Q0bZmFtpvkRg0TWlicS/cURLIfpG7sGwgqIis5R4haQ+RDB1+4oC0xmncWqy7vMESW6trh+icEL2PybwGPnzdngUqEIw5fG9huX3BmxbJjukSjWWk2CH8AaY2lHRXttzpOhpfP9c1cmrwXXUuHwTFMiKdmdwSqGbgebUP25kB9priXO88Jri3Wb739KRV5M2k6/9AspCwpOqlKN6MZm2vElNI+cXSWMHeX3666p4ALr7Vu7+q7iw4s4cO09MMJWsaiTaZBsVRhdoocsej+091JM/yJ29TVDJEMp2vEiia8HQ4k2bH9W9XCB71cpygRMYTFRDJ3Yjly4MYg7whBQnkeu8IYagCY6UZ60V73qhKRZJKuiV6ZTC+objnMPMmi9Kd05WmYFab8ZDP8s4yhU0WJNXdZGwpX7pnoi0T+g/y94sfZNGs5QuKgNEX";
    #[allow(unused)]
    const TEST_VECTOR_PUBLIC_KEY_V2: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAz/+1jPJ1HqcaCdKrTPms8XJcvnmd9alI42U2XF/4GMNTM5KF1gI6snhR/23ZLatZRFMHoK8ZCMSpGNkjLadArz52ldceTvBOhQUiWylkZQ4NfNa3xIYJubXOmkeDyfNuyLxVZvcZOko9PdT+Qx2QxDrFi2XNo2I7aVFd19/COIEkex4mJ0eA3MHFpKCdxYbcTAsGID8+kVR9L84S1JptZoG8x+iB/D3/Q4y02UsQYpFTu0vbPY84YmW03ngJdxWzS8X4/UJI/jaEn5rO4xlU5QcL0l4IybP5LRpE9XEeUHATKVOG7eNfpe9zDfKV2qQoofQMH9VvkWO4psaWDjBSdwIDAQAB";
    #[allow(unused)]
    const TEST_VECTOR_SIGNED_PUBLIC_KEY_V2: &str = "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";
    const TEST_VECTOR_SIGNING_KEY_V2: &str = "7.g1gcowE6AAEReQMYZQRQsWZChQ6ae9D+Zlj5jo398aEFWBhuyrTAdu+3y8YJWlKBfdotEItt7r6hGOJZBXJck5n99qNAKrGsn/anHAgVFNV8qbyMrh3X+hyF7F4yVDo2GLUckq91RK5oUCIjrjkZRPhuE4oKYcR0sAr6SM7JLXj/E+VyTNk5vyN3oluI8gMsuKqErWFqJC9pAhAXM8V8ju/x4f64IkA68NkWe3p0av6reJBaSrKjgMmP/fGtSegx2EMDnAu7BMf3p0VL3NJrFWOqyRhReJoVvxjXHqZryGuf81h3G7aPWoAUJNTLy1kYuqM6uEOgHo2Te8BKviM5I5sK8QDbc+8TgL9JNqckcDDnlYNhZLNpMlCr2OSgAMzKib4QP+Jf92jl4rtkpZ5MbQ7ZV8r5ojCZbbbRIKWGbILpHlgiyR3QlgoBYStlQ6PSDY8muSrYAWhT5ACecs2N7tsMAF+ri2I085YEbzYy7mioR39hKAcTAvQKumlYxBalam8Ic4JA2cma5V6SISknYP9XKjtzqJQrS9umLsK3kjr+aHvhhB3nCQhtKcwq+lQnTGHTYLlZx57ReJil3aGQeEA7SJR3QhGWRhM8TTxI9npIbOZ92/EMlWcVzuxBAK9/g5iYc2Eq/4HeodiQmJDXf6+wmzW8h5XfJsCkGOvHIr8BQpZEaC9NNAeMhDrJGYntV6NtsPLbM2x++dZR3drf8FtKO7jUd83b5O/FB8jwHto9WqEVNiIVZYeGJcRgbrzkngv9PGZWkqaAwrID7ZkA1etsjo3hnMKDAYKawujAOcz6QiPMg0GcSJIKWHtSU9pE0xnbevHxFbCgcuQVZ1EpeMx4p7UwYtstAgJkUs2vcLE1qWi2vaCDltDXmnGRWbDbl4atY1wjk1lrOQ9WNqNw8+dvOpay8V++EO3NovbflWvLb+OCM/iVDzkBYJ9GJ1mJ3QT2gPMrEmUWGCJZdGdemSoqzHDp6WSBelvuqCFxr7XRk+LjqVxNe5aZayucYkm7xYEmI6ygL9rticjYjot0imeMbEVZNz7QYtuOh385Y9ajArkK7KpwPy0Zfmqd8o2xh8Ov9pcw2PlZYwfCw808Namdi33SZRJgVt8lErk87hd0qNxdAY5vk9KPUmdNTLsMJ2+nWuNqgH6hPHijxOwi5TlaRERMZdepoq7LjLvW9QPpHtSDh28YSPSdWo4Dpc0kQlXttUu6KSmzMlelPNRPNafXK3tnAlyxTBGo1PEQymJWJAqLTWgEF4ai13QDjZnkcXR60XXRMu55fK2hoicND+rI9ienV0Q5ICM7RPNuEdiOTtd89cKO1CtD3wDiR+L3fy+PV+rSgz5uMYIXAetEmmHKV4NrIOxNJmzryoFcoCg9jjFYZqjUM3Mo//fC4Kx1r3lFhO6Md0pjcOzW91e3p4Qq7FKgxBisViKBJiqySVaLCCm711mLU0Pjz4RGyErUWamKr1CXaha8d90tbQsQyHkHf6aLtYYCsnUR+W/zjUFwIaPxjL03G8j/Csm+BqtD8YIoxdVSkMj8DMeVKrZ+LwM2FKi3+XMNYos1n8E+VY7HQKhqrWCMDzyVQdwal3iLKw4ropoGofgJ/jL8evbOCRRZ83GJOHqRgAK9jvhq16IeEYdGLx10W7CF2HDz/QmkcoDtpWtkvRCgPMV/Ze2r2+dujl8PHfY8kM6sWKPxPNww2vYBy1VnIn5x6FRBNNfh6e5I/jXkD1gCs906pCdXBP07288FnFq7NOKpasyVxpEACo7NAo/XwQQaME8ipVvnH0T5TDnhhkCLKrx5Z8N2gUKmfAfeTgOPs0EgQ0+mrK7tUJ7KsU1TBPLhS+DzqHA75IV/zOMbzaM1DhO++2E73bOwIZZ7JKWAJUFSJBudfedH1xMBvKFRAm8n1HOAASKipROmfTYglMDRHwgdtdxpqw==";
    #[allow(unused)]
    const TEST_VECTOR_VERIFYING_KEY_V2: &str = "pQEHAlDhT6pmgI0FZSIiU2IWfklBAzgvBIECIFkFIBbbApFIVFL9EgnpDaEsWYfRqom3TLwR56Whg46wGMX+kAJmztiWJVNi+VwhviAmNQw2R+QGOr05LI6B/DkJ+24zlz8OiHRPz0iV4pi5fgeDrFlMws8dxQYogZvToAphh3Zwkq8VwNiNT9n0gw29DH9rhiA1S3d2uA3KprV3wL/+trhpUsf/gkFm2g96CL02BK9F4ydeU8/TQMBBNd5Z729dO73MS3qQOTGf86Qk2C1EtmpyEUzqDncvkLpkYrIlXlQbyAIr/7G4XccC2xLnkWm5nPeivBOHc0jwR2nyit7UfVLDc1uzF/O73M677Z332CPQd8LeH6NHudy1TS2Orv1ecWPmfFrY2iwpiIYv/H3CGwJeXeyEWDrFKpi1S/gN5/7t1OVgZKzpdiUrKhDS5e45gtg9jyufSDFVL6++6ZH1kiTXf33sPOQCu/wAUIysE6nUV8vrwZmkAJgOPKMkksifBX+txq/twJPY+Ms42atoONCljSTui9+c/W88h4GzNt6iifr1BlMyWqvE47/eOrU5Nnj4fxwXbjJXQMA1mAImP7qLUy2je9Qr/fbqNGmCjNlI8WqK62FzGTIWLu28+Z5CMk2fMFquojnB+cefiUie7VDE7ebQ3O+Gwwo4QFKlMr+QhCnwuDM0udrJphBjO3BPWmoSzVJN6ndGmaJ9q7eWY1+XG+Tdb9sH2MeFKIrBVGgz82vn+vN3dBa5fsaBBq+VFD1TwEm+nieekEh8K94Y2RxSaAIazvZrYc+1yrYMe8Ng7BXZOKJ6LnW/i94qGsAzO9LybLRa22DPn7oKkr1Ak784yon33Gnm+FTBRPOUyC7ptCndFPIHrVaQ5A+uwaptIhIb+xf8EPovCK0zT1M1qWphu2qfCjT93zjWet0wKGjikIaVcehmIxhbCVn1UZJ28ml/vpnGUyub9rFkK1lGIVEs/Zj25+aN42fNsVzxtZJwIrQDveQ1leqZtdYECxjVMQDJRv13LRztojcJiWPlsfvGXIbH2JIgoZACI/XNfRH3ifr2+j5Qmr/zSgCYJnpMZPa1S0hNEZSK9y+7cbJPUupvYr/S5H+rS/bD1KhJWzOpP7oVUMPkKd7X17X00Ho/WLxSmwkzyqORa/ON6K7/tPFmO/x+n/PKJnCCAVw8jHUDwnPDbQ97Ft924WIXVIEq8jV8lBAcBd5Clx33E+YzcA8B2h7JMsgCjQP6WKIDC8o1K4XqtM5/d6XjyHWIlLdmfjXTP22J+k9TfT1g7t/muP7Es+MnlgIJFVPwg840Bz8lGSVNzXdhIh12xzbnF6IqxqqmPy+FPOaaW9h3fr9UE2O10OfzxG7Fz4yFf2oQuoRgTJqdwNES7IrCy/Xe9gtDgR4Q3VgfV6OhpU1Sh08+Kp6PsiiFGWd1HMLN+ioJpM+n6v7WsLkBZHPZgM6TaBRSsLomBoJC9sfIeB1gu6f2+pAIYF3BTwU9xK6wl++43jC6mOXtypWkeCtDbB3luFNc27QouR08pgAipUGUCXdGpg7/sgpxnxD0CwaN6j7/yZb18R27Ltej5y8QVvEOjimmIH+sijbkh8LPkX23pFTB5bUz8lvEXe92hUnfgRx2XpDza6yBNudQyUUtsZ6KbyIBP2q4IqrzM4s02bXthatBhW/Ar2uyFqanPmK8HTe+cz1i0H7cSNuHgPMIji41LR5UpJwdcAPcv/4slluyKimUvzXV0733IHCKuUwONw7TzXw+fQ4PkYNAuv4horzt2D0=";
    const TEST_VECTOR_SECURITY_STATE_V2: &str = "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";

    const TEST_USER_EMAIL: &str = "test@bitwarden.com";
    const TEST_USER_PASSWORD: &str = "asdfasdfasdf";
    const TEST_ACCOUNT_USER_KEY: &str = "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=";
    const TEST_ACCOUNT_PRIVATE_KEY: &str = "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4=";

    async fn init_v2_account_with_master_password_and_upgrade_token(
        client: &Client,
        user_id: UserId,
        upgrade_token: V2UpgradeToken,
    ) {
        initialize_user_crypto(
            client,
            InitUserCryptoRequest {
                user_id: Some(user_id),
                kdf_params: Kdf::PBKDF2 {
                    iterations: 600_000.try_into().unwrap(),
                },
                email: TEST_USER_EMAIL.into(),
                account_cryptographic_state: WrappedAccountCryptographicState::V2 {
                    private_key: TEST_VECTOR_PRIVATE_KEY_V2.parse().unwrap(),
                    signing_key: TEST_VECTOR_SIGNING_KEY_V2.parse().unwrap(),
                    security_state: TEST_VECTOR_SECURITY_STATE_V2.parse().unwrap(),
                    signed_public_key: TEST_VECTOR_SIGNED_PUBLIC_KEY_V2.parse().unwrap(),
                },
                method: InitUserCryptoMethod::MasterPasswordUnlock {
                    password: TEST_USER_PASSWORD.into(),
                    master_password_unlock: MasterPasswordUnlockData {
                        kdf: Kdf::PBKDF2 {
                            iterations: 600_000.try_into().unwrap(),
                        },
                        master_key_wrapped_user_key: TEST_ACCOUNT_USER_KEY.parse().unwrap(),
                        salt: TEST_USER_EMAIL.to_string(),
                        contained_key_id: None,
                    },
                },
                upgrade_token: Some(upgrade_token),
            },
        )
        .await
        .unwrap();
    }

    fn master_password_unlock_request(password: &str) -> InitUserCryptoRequest {
        InitUserCryptoRequest {
            user_id: Some(UserId::new_v4()),
            kdf_params: Kdf::PBKDF2 {
                iterations: 600_000.try_into().unwrap(),
            },
            email: TEST_USER_EMAIL.to_string(),
            account_cryptographic_state: WrappedAccountCryptographicState::V1 {
                private_key: TEST_ACCOUNT_PRIVATE_KEY.parse().unwrap(),
            },
            method: InitUserCryptoMethod::MasterPasswordUnlock {
                password: password.to_string(),
                master_password_unlock: MasterPasswordUnlockData {
                    kdf: Kdf::PBKDF2 {
                        iterations: 600_000.try_into().unwrap(),
                    },
                    master_key_wrapped_user_key: TEST_ACCOUNT_USER_KEY.parse().unwrap(),
                    salt: TEST_USER_EMAIL.to_string(),
                    contained_key_id: None,
                },
            },
            upgrade_token: None,
        }
    }

    #[tokio::test]
    async fn test_update_kdf() {
        let client = Client::new_test(None);

        let priv_key: EncString = "2.kmLY8NJVuiKBFJtNd/ZFpA==|qOodlRXER+9ogCe3yOibRHmUcSNvjSKhdDuztLlucs10jLiNoVVVAc+9KfNErLSpx5wmUF1hBOJM8zwVPjgQTrmnNf/wuDpwiaCxNYb/0v4FygPy7ccAHK94xP1lfqq7U9+tv+/yiZSwgcT+xF0wFpoxQeNdNRFzPTuD9o4134n8bzacD9DV/WjcrXfRjbBCzzuUGj1e78+A7BWN7/5IWLz87KWk8G7O/W4+8PtEzlwkru6Wd1xO19GYU18oArCWCNoegSmcGn7w7NDEXlwD403oY8Oa7ylnbqGE28PVJx+HLPNIdSC6YKXeIOMnVs7Mctd/wXC93zGxAWD6ooTCzHSPVV50zKJmWIG2cVVUS7j35H3rGDtUHLI+ASXMEux9REZB8CdVOZMzp2wYeiOpggebJy6MKOZqPT1R3X0fqF2dHtRFPXrNsVr1Qt6bS9qTyO4ag1/BCvXF3P1uJEsI812BFAne3cYHy5bIOxuozPfipJrTb5WH35bxhElqwT3y/o/6JWOGg3HLDun31YmiZ2HScAsUAcEkA4hhoTNnqy4O2s3yVbCcR7jF7NLsbQc0MDTbnjxTdI4VnqUIn8s2c9hIJy/j80pmO9Bjxp+LQ9a2hUkfHgFhgHxZUVaeGVth8zG2kkgGdrp5VHhxMVFfvB26Ka6q6qE/UcS2lONSv+4T8niVRJz57qwctj8MNOkA3PTEfe/DP/LKMefke31YfT0xogHsLhDkx+mS8FCc01HReTjKLktk/Jh9mXwC5oKwueWWwlxI935ecn+3I2kAuOfMsgPLkoEBlwgiREC1pM7VVX1x8WmzIQVQTHd4iwnX96QewYckGRfNYWz/zwvWnjWlfcg8kRSe+68EHOGeRtC5r27fWLqRc0HNcjwpgHkI/b6czerCe8+07TWql4keJxJxhBYj3iOH7r9ZS8ck51XnOb8tGL1isimAJXodYGzakwktqHAD7MZhS+P02O+6jrg7d+yPC2ZCuS/3TOplYOCHQIhnZtR87PXTUwr83zfOwAwCyv6KP84JUQ45+DItrXLap7nOVZKQ5QxYIlbThAO6eima6Zu5XHfqGPMNWv0bLf5+vAjIa5np5DJrSwz9no/hj6CUh0iyI+SJq4RGI60lKtypMvF6MR3nHLEHOycRUQbZIyTHWl4QQLdHzuwN9lv10ouTEvNr6sFflAX2yb6w3hlCo7oBytH3rJekjb3IIOzBpeTPIejxzVlh0N9OT5MZdh4sNKYHUoWJ8mnfjdM+L4j5Q2Kgk/XiGDgEebkUxiEOQUdVpePF5uSCE+TPav/9FIRGXGiFn6NJMaU7aBsDTFBLloffFLYDpd8/bTwoSvifkj7buwLYM+h/qcnfdy5FWau1cKav+Blq/ZC0qBpo658RTC8ZtseAFDgXoQZuksM10hpP9bzD04Bx30xTGX81QbaSTNwSEEVrOtIhbDrj9OI43KH4O6zLzK+t30QxAv5zjk10RZ4+5SAdYndIlld9Y62opCfPDzRy3ubdve4ZEchpIKWTQvIxq3T5ogOhGaWBVYnkMtM2GVqvWV//46gET5SH/MdcwhACUcZ9kCpMnWH9CyyUwYvTT3UlNyV+DlS27LMPvaw7tx7qa+GfNCoCBd8S4esZpQYK/WReiS8=|pc7qpD42wxyXemdNPuwxbh8iIaryrBPu8f/DGwYdHTw=".parse().unwrap();

        let kdf = Kdf::PBKDF2 {
            iterations: 100_000.try_into().unwrap(),
        };

        initialize_user_crypto(
            &client,
            InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: kdf.clone(),
                email: "test@bitwarden.com".into(),
                account_cryptographic_state: WrappedAccountCryptographicState::V1 { private_key: priv_key.to_owned() },
                method: InitUserCryptoMethod::MasterPasswordUnlock {
                    password: "asdfasdfasdf".into(),
                    master_password_unlock: MasterPasswordUnlockData {
                        kdf: kdf.clone(),
                        master_key_wrapped_user_key: "2.u2HDQ/nH2J7f5tYHctZx6Q==|NnUKODz8TPycWJA5svexe1wJIz2VexvLbZh2RDfhj5VI3wP8ZkR0Vicvdv7oJRyLI1GyaZDBCf9CTBunRTYUk39DbZl42Rb+Xmzds02EQhc=|rwuo5wgqvTJf3rgwOUfabUyzqhguMYb3sGBjOYqjevc=".parse().unwrap(),
                        salt: "test@bitwarden.com".to_string(),
                        contained_key_id: None,
                    },
                },
                upgrade_token: None,
            },
        )
            .await
            .unwrap();

        let new_kdf = Kdf::PBKDF2 {
            iterations: 600_000.try_into().unwrap(),
        };
        let new_kdf_response = make_update_kdf(&client, "123412341234", &new_kdf)
            .await
            .unwrap();

        let client2 = Client::new_test(None);

        initialize_user_crypto(
            &client2,
            InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: new_kdf.clone(),
                email: "test@bitwarden.com".into(),
                account_cryptographic_state: WrappedAccountCryptographicState::V1 {
                    private_key: priv_key.to_owned(),
                },
                method: InitUserCryptoMethod::MasterPasswordUnlock {
                    password: "123412341234".to_string(),
                    master_password_unlock: MasterPasswordUnlockData {
                        kdf: new_kdf.clone(),
                        master_key_wrapped_user_key: new_kdf_response
                            .master_password_unlock_data
                            .master_key_wrapped_user_key,
                        salt: "test@bitwarden.com".to_string(),
                        contained_key_id: None,
                    },
                },
                upgrade_token: None,
            },
        )
        .await
        .unwrap();

        let new_hash = client2
            .kdf()
            .hash_password(
                "test@bitwarden.com".into(),
                "123412341234".into(),
                new_kdf.clone(),
                bitwarden_crypto::HashPurpose::ServerAuthorization,
            )
            .await
            .unwrap();

        assert_eq!(
            new_hash,
            new_kdf_response
                .master_password_authentication_data
                .master_password_authentication_hash
        );

        let client_key = {
            let key_store = client.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_base64()
        };

        let client2_key = {
            let key_store = client2.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_base64()
        };

        assert_eq!(client_key, client2_key);
    }

    #[tokio::test]
    async fn test_update_password() {
        let client = Client::new_test(None);

        let priv_key: EncString = "2.kmLY8NJVuiKBFJtNd/ZFpA==|qOodlRXER+9ogCe3yOibRHmUcSNvjSKhdDuztLlucs10jLiNoVVVAc+9KfNErLSpx5wmUF1hBOJM8zwVPjgQTrmnNf/wuDpwiaCxNYb/0v4FygPy7ccAHK94xP1lfqq7U9+tv+/yiZSwgcT+xF0wFpoxQeNdNRFzPTuD9o4134n8bzacD9DV/WjcrXfRjbBCzzuUGj1e78+A7BWN7/5IWLz87KWk8G7O/W4+8PtEzlwkru6Wd1xO19GYU18oArCWCNoegSmcGn7w7NDEXlwD403oY8Oa7ylnbqGE28PVJx+HLPNIdSC6YKXeIOMnVs7Mctd/wXC93zGxAWD6ooTCzHSPVV50zKJmWIG2cVVUS7j35H3rGDtUHLI+ASXMEux9REZB8CdVOZMzp2wYeiOpggebJy6MKOZqPT1R3X0fqF2dHtRFPXrNsVr1Qt6bS9qTyO4ag1/BCvXF3P1uJEsI812BFAne3cYHy5bIOxuozPfipJrTb5WH35bxhElqwT3y/o/6JWOGg3HLDun31YmiZ2HScAsUAcEkA4hhoTNnqy4O2s3yVbCcR7jF7NLsbQc0MDTbnjxTdI4VnqUIn8s2c9hIJy/j80pmO9Bjxp+LQ9a2hUkfHgFhgHxZUVaeGVth8zG2kkgGdrp5VHhxMVFfvB26Ka6q6qE/UcS2lONSv+4T8niVRJz57qwctj8MNOkA3PTEfe/DP/LKMefke31YfT0xogHsLhDkx+mS8FCc01HReTjKLktk/Jh9mXwC5oKwueWWwlxI935ecn+3I2kAuOfMsgPLkoEBlwgiREC1pM7VVX1x8WmzIQVQTHd4iwnX96QewYckGRfNYWz/zwvWnjWlfcg8kRSe+68EHOGeRtC5r27fWLqRc0HNcjwpgHkI/b6czerCe8+07TWql4keJxJxhBYj3iOH7r9ZS8ck51XnOb8tGL1isimAJXodYGzakwktqHAD7MZhS+P02O+6jrg7d+yPC2ZCuS/3TOplYOCHQIhnZtR87PXTUwr83zfOwAwCyv6KP84JUQ45+DItrXLap7nOVZKQ5QxYIlbThAO6eima6Zu5XHfqGPMNWv0bLf5+vAjIa5np5DJrSwz9no/hj6CUh0iyI+SJq4RGI60lKtypMvF6MR3nHLEHOycRUQbZIyTHWl4QQLdHzuwN9lv10ouTEvNr6sFflAX2yb6w3hlCo7oBytH3rJekjb3IIOzBpeTPIejxzVlh0N9OT5MZdh4sNKYHUoWJ8mnfjdM+L4j5Q2Kgk/XiGDgEebkUxiEOQUdVpePF5uSCE+TPav/9FIRGXGiFn6NJMaU7aBsDTFBLloffFLYDpd8/bTwoSvifkj7buwLYM+h/qcnfdy5FWau1cKav+Blq/ZC0qBpo658RTC8ZtseAFDgXoQZuksM10hpP9bzD04Bx30xTGX81QbaSTNwSEEVrOtIhbDrj9OI43KH4O6zLzK+t30QxAv5zjk10RZ4+5SAdYndIlld9Y62opCfPDzRy3ubdve4ZEchpIKWTQvIxq3T5ogOhGaWBVYnkMtM2GVqvWV//46gET5SH/MdcwhACUcZ9kCpMnWH9CyyUwYvTT3UlNyV+DlS27LMPvaw7tx7qa+GfNCoCBd8S4esZpQYK/WReiS8=|pc7qpD42wxyXemdNPuwxbh8iIaryrBPu8f/DGwYdHTw=".parse().unwrap();

        let kdf = Kdf::PBKDF2 {
            iterations: 100_000.try_into().unwrap(),
        };

        initialize_user_crypto(
            &client,
            InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: kdf.clone(),
                email: "test@bitwarden.com".into(),
                account_cryptographic_state: WrappedAccountCryptographicState::V1 { private_key: priv_key.to_owned() },
                method: InitUserCryptoMethod::MasterPasswordUnlock {
                    password: "asdfasdfasdf".to_string(),
                    master_password_unlock: MasterPasswordUnlockData {
                        kdf: kdf.clone(),
                        master_key_wrapped_user_key: "2.u2HDQ/nH2J7f5tYHctZx6Q==|NnUKODz8TPycWJA5svexe1wJIz2VexvLbZh2RDfhj5VI3wP8ZkR0Vicvdv7oJRyLI1GyaZDBCf9CTBunRTYUk39DbZl42Rb+Xmzds02EQhc=|rwuo5wgqvTJf3rgwOUfabUyzqhguMYb3sGBjOYqjevc=".parse().unwrap(),
                        salt: "test@bitwarden.com".to_string(),
                        contained_key_id: None,
                    },
                },
                upgrade_token: None,
            },
        )
            .await
            .unwrap();

        let new_password_response = make_update_password(&client, "123412341234".into())
            .await
            .unwrap();

        let client2 = Client::new_test(None);

        initialize_user_crypto(
            &client2,
            InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: kdf.clone(),
                email: "test@bitwarden.com".into(),
                account_cryptographic_state: WrappedAccountCryptographicState::V1 {
                    private_key: priv_key.to_owned(),
                },
                method: InitUserCryptoMethod::MasterPasswordUnlock {
                    password: "123412341234".into(),
                    master_password_unlock: MasterPasswordUnlockData {
                        kdf: kdf.clone(),
                        master_key_wrapped_user_key: new_password_response.new_key,
                        salt: "test@bitwarden.com".to_string(),
                        contained_key_id: None,
                    },
                },
                upgrade_token: None,
            },
        )
        .await
        .unwrap();

        let new_hash = client2
            .kdf()
            .hash_password(
                "test@bitwarden.com".into(),
                "123412341234".into(),
                kdf.clone(),
                bitwarden_crypto::HashPurpose::ServerAuthorization,
            )
            .await
            .unwrap();

        assert_eq!(new_hash, new_password_response.password_hash);

        let client_key = {
            let key_store = client.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_base64()
        };

        let client2_key = {
            let key_store = client2.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_base64()
        };

        assert_eq!(client_key, client2_key);
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_pin() {
        let client = Client::new_test(None);

        let priv_key: EncString = "2.kmLY8NJVuiKBFJtNd/ZFpA==|qOodlRXER+9ogCe3yOibRHmUcSNvjSKhdDuztLlucs10jLiNoVVVAc+9KfNErLSpx5wmUF1hBOJM8zwVPjgQTrmnNf/wuDpwiaCxNYb/0v4FygPy7ccAHK94xP1lfqq7U9+tv+/yiZSwgcT+xF0wFpoxQeNdNRFzPTuD9o4134n8bzacD9DV/WjcrXfRjbBCzzuUGj1e78+A7BWN7/5IWLz87KWk8G7O/W4+8PtEzlwkru6Wd1xO19GYU18oArCWCNoegSmcGn7w7NDEXlwD403oY8Oa7ylnbqGE28PVJx+HLPNIdSC6YKXeIOMnVs7Mctd/wXC93zGxAWD6ooTCzHSPVV50zKJmWIG2cVVUS7j35H3rGDtUHLI+ASXMEux9REZB8CdVOZMzp2wYeiOpggebJy6MKOZqPT1R3X0fqF2dHtRFPXrNsVr1Qt6bS9qTyO4ag1/BCvXF3P1uJEsI812BFAne3cYHy5bIOxuozPfipJrTb5WH35bxhElqwT3y/o/6JWOGg3HLDun31YmiZ2HScAsUAcEkA4hhoTNnqy4O2s3yVbCcR7jF7NLsbQc0MDTbnjxTdI4VnqUIn8s2c9hIJy/j80pmO9Bjxp+LQ9a2hUkfHgFhgHxZUVaeGVth8zG2kkgGdrp5VHhxMVFfvB26Ka6q6qE/UcS2lONSv+4T8niVRJz57qwctj8MNOkA3PTEfe/DP/LKMefke31YfT0xogHsLhDkx+mS8FCc01HReTjKLktk/Jh9mXwC5oKwueWWwlxI935ecn+3I2kAuOfMsgPLkoEBlwgiREC1pM7VVX1x8WmzIQVQTHd4iwnX96QewYckGRfNYWz/zwvWnjWlfcg8kRSe+68EHOGeRtC5r27fWLqRc0HNcjwpgHkI/b6czerCe8+07TWql4keJxJxhBYj3iOH7r9ZS8ck51XnOb8tGL1isimAJXodYGzakwktqHAD7MZhS+P02O+6jrg7d+yPC2ZCuS/3TOplYOCHQIhnZtR87PXTUwr83zfOwAwCyv6KP84JUQ45+DItrXLap7nOVZKQ5QxYIlbThAO6eima6Zu5XHfqGPMNWv0bLf5+vAjIa5np5DJrSwz9no/hj6CUh0iyI+SJq4RGI60lKtypMvF6MR3nHLEHOycRUQbZIyTHWl4QQLdHzuwN9lv10ouTEvNr6sFflAX2yb6w3hlCo7oBytH3rJekjb3IIOzBpeTPIejxzVlh0N9OT5MZdh4sNKYHUoWJ8mnfjdM+L4j5Q2Kgk/XiGDgEebkUxiEOQUdVpePF5uSCE+TPav/9FIRGXGiFn6NJMaU7aBsDTFBLloffFLYDpd8/bTwoSvifkj7buwLYM+h/qcnfdy5FWau1cKav+Blq/ZC0qBpo658RTC8ZtseAFDgXoQZuksM10hpP9bzD04Bx30xTGX81QbaSTNwSEEVrOtIhbDrj9OI43KH4O6zLzK+t30QxAv5zjk10RZ4+5SAdYndIlld9Y62opCfPDzRy3ubdve4ZEchpIKWTQvIxq3T5ogOhGaWBVYnkMtM2GVqvWV//46gET5SH/MdcwhACUcZ9kCpMnWH9CyyUwYvTT3UlNyV+DlS27LMPvaw7tx7qa+GfNCoCBd8S4esZpQYK/WReiS8=|pc7qpD42wxyXemdNPuwxbh8iIaryrBPu8f/DGwYdHTw=".parse().unwrap();

        initialize_user_crypto(
            &client,
            InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: Kdf::PBKDF2 {
                    iterations: 100_000.try_into().unwrap(),
                },
                email: "test@bitwarden.com".into(),
                account_cryptographic_state: WrappedAccountCryptographicState::V1 { private_key: priv_key.to_owned() },
                method: InitUserCryptoMethod::MasterPasswordUnlock {
                    password: "asdfasdfasdf".into(),
                    master_password_unlock: MasterPasswordUnlockData {
                        kdf: Kdf::PBKDF2 {
                            iterations: 100_000.try_into().unwrap(),
                        },
                        master_key_wrapped_user_key: "2.u2HDQ/nH2J7f5tYHctZx6Q==|NnUKODz8TPycWJA5svexe1wJIz2VexvLbZh2RDfhj5VI3wP8ZkR0Vicvdv7oJRyLI1GyaZDBCf9CTBunRTYUk39DbZl42Rb+Xmzds02EQhc=|rwuo5wgqvTJf3rgwOUfabUyzqhguMYb3sGBjOYqjevc=".parse().unwrap(),
                        salt: "test@bitwarden.com".to_string(),
                        contained_key_id: None,
                    },
                },
                upgrade_token: None,
            },
        )
            .await
            .unwrap();

        let pin_key = derive_pin_key(&client, "1234".into()).await.unwrap();

        // Verify we can unlock with the pin
        let client2 = Client::new_test(None);
        initialize_user_crypto(
            &client2,
            InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: Kdf::PBKDF2 {
                    iterations: 100_000.try_into().unwrap(),
                },
                email: "test@bitwarden.com".into(),
                account_cryptographic_state: WrappedAccountCryptographicState::V1 {
                    private_key: priv_key.to_owned(),
                },
                method: InitUserCryptoMethod::Pin {
                    pin: "1234".into(),
                    pin_protected_user_key: pin_key.pin_protected_user_key,
                },
                upgrade_token: None,
            },
        )
        .await
        .unwrap();

        let client_key = {
            let key_store = client.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_base64()
        };

        let client2_key = {
            let key_store = client2.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_base64()
        };

        assert_eq!(client_key, client2_key);

        // Verify we can derive the pin protected user key from the encrypted pin
        let pin_protected_user_key = derive_pin_user_key(&client, pin_key.encrypted_pin)
            .await
            .unwrap();

        let client3 = Client::new_test(None);

        initialize_user_crypto(
            &client3,
            InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: Kdf::PBKDF2 {
                    iterations: 100_000.try_into().unwrap(),
                },
                email: "test@bitwarden.com".into(),
                account_cryptographic_state: WrappedAccountCryptographicState::V1 {
                    private_key: priv_key.to_owned(),
                },
                method: InitUserCryptoMethod::Pin {
                    pin: "1234".into(),
                    pin_protected_user_key,
                },
                upgrade_token: None,
            },
        )
        .await
        .unwrap();

        let client_key = {
            let key_store = client.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_base64()
        };

        let client3_key = {
            let key_store = client3.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_base64()
        };

        assert_eq!(client_key, client3_key);
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_pin_envelope() {
        let user_key = "5yKAZ4TSSEGje54MV5lc5ty6crkqUz4xvl+8Dm/piNLKf6OgRi2H0uzttNTXl9z6ILhkmuIXzGpAVc2YdorHgQ==";
        let test_pin = "1234";

        let client1 = Client::new_test(None);
        initialize_user_crypto(
            &client1,
            InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: Kdf::PBKDF2 {
                    iterations: 100_000.try_into().unwrap(),
                },
                email: "test@bitwarden.com".into(),
                account_cryptographic_state: {
                    let store: KeyStore<KeySlotIds> = KeyStore::default();
                    let mut ctx = store.context_mut();
                    WrappedAccountCryptographicState::make_v1(&mut ctx)
                        .unwrap()
                        .1
                },
                method: InitUserCryptoMethod::DecryptedKey {
                    decrypted_user_key: user_key.to_string(),
                },
                upgrade_token: None,
            },
        )
        .await
        .unwrap();

        let enroll_response = client1.crypto().enroll_pin(test_pin.to_string()).unwrap();

        let client2 = Client::new_test(None);
        initialize_user_crypto(
            &client2,
            InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                // NOTE: THIS CHANGES KDF SETTINGS. We ensure in this test that even with different
                // KDF settings the pin can unlock the user key.
                kdf_params: Kdf::PBKDF2 {
                    iterations: 600_000.try_into().unwrap(),
                },
                email: "test@bitwarden.com".into(),
                account_cryptographic_state: {
                    let store: KeyStore<KeySlotIds> = KeyStore::default();
                    let mut ctx = store.context_mut();
                    WrappedAccountCryptographicState::make_v1(&mut ctx)
                        .unwrap()
                        .1
                },
                method: InitUserCryptoMethod::PinEnvelope {
                    pin: test_pin.to_string(),
                    pin_protected_user_key_envelope: enroll_response
                        .pin_protected_user_key_envelope,
                },
                upgrade_token: None,
            },
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_pin_state() {
        use crate::key_management::pin_lock_system::PinLockType;

        let client1 = Client::init_test_account(test_bitwarden_com_account()).await;
        client1
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));

        PinLockSystem::with_client(&client1)
            .set_pin("1234".into(), PinLockType::BeforeFirstUnlock)
            .await
            .expect("set_pin succeeds");

        let persistent_envelope = client1
            .km_state_bridge()
            .get_persistent_pin_envelope()
            .await
            .expect("persistent pin envelope present after BFU set_pin");
        let encrypted_pin = client1
            .km_state_bridge()
            .get_encrypted_pin()
            .await
            .expect("encrypted pin present after set_pin");

        // Fresh client simulating an app restart with the same persisted PIN state.
        let client2 = Client::init_test_account(test_bitwarden_com_account()).await;
        client2
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        client2
            .km_state_bridge()
            .set_persistent_pin_envelope(&persistent_envelope)
            .await;
        client2
            .km_state_bridge()
            .set_encrypted_pin(&encrypted_pin)
            .await;

        let client1_key = {
            let key_store = client1.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_owned()
        };

        let client2_key = {
            let key_store = client2.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_owned()
        };

        assert_eq!(client1_key, client2_key);
    }

    /// A client with an AfterFirstUnlock PIN whose ephemeral envelope was dropped, as reopening
    /// the app does.
    async fn client_with_dropped_pin_envelope() -> Client {
        use crate::key_management::pin_lock_system::PinLockType;

        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        PinLockSystem::with_client(&client)
            .set_pin("1234".into(), PinLockType::AfterFirstUnlock)
            .await
            .expect("set_pin succeeds");
        client
            .km_state_bridge()
            .clear_ephemeral_pin_envelope()
            .await;
        client
    }

    #[tokio::test]
    async fn test_on_unlock_handler_reseals_pin_envelope() {
        let client = client_with_dropped_pin_envelope().await;

        on_unlock_handler(&client, None).await.unwrap();

        assert!(
            client
                .km_state_bridge()
                .get_ephemeral_pin_envelope()
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn test_on_unlock_handler_without_migrations_leaves_pin_envelope() {
        let client = client_with_dropped_pin_envelope().await;
        client.crypto().disable_local_unlock_migrations();

        on_unlock_handler(&client, None).await.unwrap();

        assert!(
            client
                .km_state_bridge()
                .get_ephemeral_pin_envelope()
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_pin_state_without_envelope() {
        // No PIN envelope in state, as after an app restart with an AfterFirstUnlock PIN
        let client = Client::new_test(None);
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));

        let result = initialize_user_crypto(
            &client,
            InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: Kdf::default_pbkdf2(),
                email: "test@bitwarden.com".into(),
                account_cryptographic_state: {
                    let store: KeyStore<KeySlotIds> = KeyStore::default();
                    let mut ctx = store.context_mut();
                    WrappedAccountCryptographicState::make_v1(&mut ctx)
                        .unwrap()
                        .1
                },
                method: InitUserCryptoMethod::PinState {
                    pin: "1234".to_string(),
                },
                upgrade_token: None,
            },
        )
        .await;

        assert!(matches!(
            result,
            Err(EncryptionSettingsError::PinUnlockNotAvailable)
        ));
    }

    #[test]
    fn test_enroll_admin_password_reset() {
        let client = Client::new(None);

        let user_key = "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=".parse().unwrap();
        let private_key = "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4=".parse().unwrap();
        client
            .internal
            .initialize_user_crypto_master_password_unlock(
                "asdfasdfasdf".to_string(),
                MasterPasswordUnlockData {
                    kdf: Kdf::PBKDF2 {
                        iterations: NonZeroU32::new(600_000).unwrap(),
                    },
                    master_key_wrapped_user_key: user_key,
                    salt: "test@bitwarden.com".to_string(),
                    contained_key_id: None,
                },
                WrappedAccountCryptographicState::V1 { private_key },
                &None,
            )
            .unwrap();

        let public_key: B64 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsy7RFHcX3C8Q4/OMmhhbFReYWfB45W9PDTEA8tUZwZmtOiN2RErIS2M1c+K/4HoDJ/TjpbX1f2MZcr4nWvKFuqnZXyewFc+jmvKVewYi+NAu2++vqKq2kKcmMNhwoQDQdQIVy/Uqlp4Cpi2cIwO6ogq5nHNJGR3jm+CpyrafYlbz1bPvL3hbyoGDuG2tgADhyhXUdFuef2oF3wMvn1lAJAvJnPYpMiXUFmj1ejmbwtlxZDrHgUJvUcp7nYdwUKaFoi+sOttHn3u7eZPtNvxMjhSS/X/1xBIzP/mKNLdywH5LoRxniokUk+fV3PYUxJsiU3lV0Trc/tH46jqd8ZGjmwIDAQAB".parse().unwrap();

        let encrypted = enroll_admin_password_reset(&client, public_key).unwrap();

        let private_key: B64 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCzLtEUdxfcLxDj84yaGFsVF5hZ8Hjlb08NMQDy1RnBma06I3ZESshLYzVz4r/gegMn9OOltfV/Yxlyvida8oW6qdlfJ7AVz6Oa8pV7BiL40C7b76+oqraQpyYw2HChANB1AhXL9SqWngKmLZwjA7qiCrmcc0kZHeOb4KnKtp9iVvPVs+8veFvKgYO4ba2AAOHKFdR0W55/agXfAy+fWUAkC8mc9ikyJdQWaPV6OZvC2XFkOseBQm9Rynudh3BQpoWiL6w620efe7t5k+02/EyOFJL9f/XEEjM/+Yo0t3LAfkuhHGeKiRST59Xc9hTEmyJTeVXROtz+0fjqOp3xkaObAgMBAAECggEACs4xhnO0HaZhh1/iH7zORMIRXKeyxP2LQiTR8xwN5JJ9wRWmGAR9VasS7EZFTDidIGVME2u/h4s5EqXnhxfO+0gGksVvgNXJ/qw87E8K2216g6ZNo6vSGA7H1GH2voWwejJ4/k/cJug6dz2S402rRAKh2Wong1arYHSkVlQp3diiMa5FHAOSE+Cy09O2ZsaF9IXQYUtlW6AVXFrBEPYH2kvkaPXchh8VETMijo6tbvoKLnUHe+wTaDMls7hy8exjtVyI59r3DNzjy1lNGaGb5QSnFMXR+eHhPZc844Wv02MxC15zKABADrl58gpJyjTl6XpDdHCYGsmGpVGH3X9TQQKBgQDz/9beFjzq59ve6rGwn+EtnQfSsyYT+jr7GN8lNEXb3YOFXBgPhfFIcHRh2R00Vm9w2ApfAx2cd8xm2I6HuvQ1Os7g26LWazvuWY0Qzb+KaCLQTEGH1RnTq6CCG+BTRq/a3J8M4t38GV5TWlzv8wr9U4dl6FR4efjb65HXs1GQ4QKBgQC7/uHfrOTEHrLeIeqEuSl0vWNqEotFKdKLV6xpOvNuxDGbgW4/r/zaxDqt0YBOXmRbQYSEhmO3oy9J6XfE1SUln0gbavZeW0HESCAmUIC88bDnspUwS9RxauqT5aF8ODKN/bNCWCnBM1xyonPOs1oT1nyparJVdQoG//Y7vkB3+wKBgBqLqPq8fKAp3XfhHLfUjREDVoiLyQa/YI9U42IOz9LdxKNLo6p8rgVthpvmnRDGnpUuS+KOWjhdqDVANjF6G3t3DG7WNl8Rh5Gk2H4NhFswfSkgQrjebFLlBy9gjQVCWXt8KSmjvPbiY6q52Aaa8IUjA0YJAregvXxfopxO+/7BAoGARicvEtDp7WWnSc1OPoj6N14VIxgYcI7SyrzE0d/1x3ffKzB5e7qomNpxKzvqrVP8DzG7ydh8jaKPmv1MfF8tpYRy3AhmN3/GYwCnPqT75YYrhcrWcVdax5gmQVqHkFtIQkRSCIftzPLlpMGKha/YBV8c1fvC4LD0NPh/Ynv0gtECgYEAyOZg95/kte0jpgUEgwuMrzkhY/AaUJULFuR5MkyvReEbtSBQwV5tx60+T95PHNiFooWWVXiLMsAgyI2IbkxVR1Pzdri3gWK5CTfqb7kLuaj/B7SGvBa2Sxo478KS5K8tBBBWkITqo+wLC0mn3uZi1dyMWO1zopTA+KtEGF2dtGQ=".parse().unwrap();

        let private_key = Pkcs8PrivateKeyBytes::from(private_key.as_bytes());
        let private_key = PrivateKey::from_der(&private_key).unwrap();
        #[expect(deprecated)]
        let decrypted: SymmetricCryptoKey =
            encrypted.decapsulate_key_unsigned(&private_key).unwrap();

        let key_store = client.internal.get_key_store();
        let ctx = key_store.context();
        #[allow(deprecated)]
        let expected = ctx
            .dangerous_get_symmetric_key(SymmetricKeySlotId::User)
            .unwrap();

        assert_eq!(decrypted, *expected);
    }

    /// Returns a composite ML-KEM organization key pair and its encoded public key.
    fn composite_organization_key() -> (PrivateKey, B64) {
        let private_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);
        let public_key = B64::from(private_key.to_public_key().to_encoded().unwrap());

        (private_key, public_key)
    }

    /// Decapsulates an account recovery key with the organization's private key.
    fn decapsulate_account_recovery_key(
        account_recovery_key: &UnsignedSharedKey,
        organization_key: PrivateKey,
    ) -> SymmetricCryptoKey {
        let key_store = KeyStore::<KeySlotIds>::default();
        let mut ctx = key_store.context_mut();
        let organization_key = ctx.add_local_private_key(organization_key);
        let user_key = account_recovery_key
            .decapsulate(
                organization_key,
                UnsignedSharedKeyNamespace::AccountRecovery,
                &mut ctx,
            )
            .unwrap();

        #[expect(deprecated)]
        ctx.dangerous_get_symmetric_key(user_key).unwrap().clone()
    }

    #[test]
    fn test_enroll_admin_password_reset_composite_organization_key() {
        let client = Client::new_test(None);
        let user_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
        #[expect(deprecated)]
        client
            .internal
            .get_key_store()
            .context_mut()
            .set_symmetric_key(SymmetricKeySlotId::User, user_key.clone())
            .unwrap();
        let (organization_key, public_key) = composite_organization_key();

        let account_recovery_key = enroll_admin_password_reset(&client, public_key).unwrap();

        assert_eq!(
            decapsulate_account_recovery_key(&account_recovery_key, organization_key),
            user_key
        );
    }

    #[tokio::test]
    async fn test_make_user_tde_registration_composite_organization_key() {
        let (organization_key, public_key) = composite_organization_key();

        let response = Client::new_test(None)
            .crypto()
            .make_user_tde_registration(public_key)
            .await
            .unwrap();

        assert_eq!(
            decapsulate_account_recovery_key(&response.reset_password_key, organization_key),
            response.user_key
        );
    }

    #[tokio::test]
    async fn test_make_user_jit_registration_composite_organization_key() {
        let (organization_key, public_key) = composite_organization_key();

        let response = Client::new_test(None)
            .crypto()
            .make_user_jit_master_password_registration(
                TEST_USER_PASSWORD.to_string(),
                "test@bitwarden.com".to_string(),
                public_key,
            )
            .await
            .unwrap();

        assert_eq!(
            decapsulate_account_recovery_key(&response.reset_password_key, organization_key),
            response.user_key
        );
    }

    #[test]
    fn test_derive_key_connector() {
        let request = DeriveKeyConnectorRequest {
            password: "asdfasdfasdf".to_string(),
            email: "test@bitwarden.com".to_string(),
            kdf: Kdf::PBKDF2 {
                iterations: NonZeroU32::new(600_000).unwrap(),
            },
            user_key_encrypted: "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=".parse().unwrap(),
        };

        let result = derive_key_connector(request).unwrap();

        assert_eq!(
            result.to_string(),
            "ySXq1RVLKEaV1eoQE/ui9aFKIvXTl9PAXwp1MljfF50="
        );
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_master_password_unlock() {
        let client = Client::new_test(None);

        initialize_user_crypto(&client, master_password_unlock_request(TEST_USER_PASSWORD))
            .await
            .unwrap();

        let key_store = client.internal.get_key_store();
        {
            let context = key_store.context();
            assert!(context.has_symmetric_key(SymmetricKeySlotId::User));
            assert!(context.has_private_key(PrivateKeySlotId::UserPrivateKey));
        }
        let login_method = client.internal.get_login_method().await.unwrap();
        if let UserLoginMethod::Username {
            email,
            kdf,
            client_id,
            ..
        } = login_method
        {
            assert_eq!(&email, TEST_USER_EMAIL);
            assert_eq!(
                kdf,
                Kdf::PBKDF2 {
                    iterations: 600_000.try_into().unwrap(),
                }
            );
            assert_eq!(&client_id, "");
        } else {
            panic!("Expected username login method");
        }
    }

    #[derive(Default)]
    struct CountingUnlockHandler {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl UnlockHandler for CountingUnlockHandler {
        async fn on_unlock(&self, _client: &Client, _method: Option<&InitUserCryptoMethod>) {
            self.calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_calls_unlock_handlers_once() {
        let client = Client::new_test(None);
        let handler = Arc::new(CountingUnlockHandler::default());
        client.register_unlock_handler(handler.clone());

        initialize_user_crypto(&client, master_password_unlock_request(TEST_USER_PASSWORD))
            .await
            .unwrap();

        assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
    }

    #[derive(Default)]
    struct MasterPasswordUnlockHandler {
        master_password_unlocks: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl UnlockHandler for MasterPasswordUnlockHandler {
        async fn on_unlock(&self, _client: &Client, method: Option<&InitUserCryptoMethod>) {
            if matches!(
                method,
                Some(InitUserCryptoMethod::MasterPasswordUnlock { .. })
            ) {
                self.master_password_unlocks.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_passes_the_unlock_method_to_unlock_handlers() {
        let client = Client::new_test(None);
        let handler = Arc::new(MasterPasswordUnlockHandler::default());
        client.register_unlock_handler(handler.clone());

        initialize_user_crypto(&client, master_password_unlock_request(TEST_USER_PASSWORD))
            .await
            .unwrap();

        assert_eq!(handler.master_password_unlocks.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_with_wrong_password_does_not_call_unlock_handlers() {
        let client = Client::new_test(None);
        let handler = Arc::new(CountingUnlockHandler::default());
        client.register_unlock_handler(handler.clone());

        let result =
            initialize_user_crypto(&client, master_password_unlock_request("wrong password")).await;

        assert!(matches!(
            result,
            Err(EncryptionSettingsError::Crypto(CryptoError::Decrypt))
        ));
        assert_eq!(handler.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_without_local_unlock_migrations_calls_unlock_handlers_once()
     {
        let client = Client::new_test(None);
        client.crypto().disable_local_unlock_migrations();
        let handler = Arc::new(CountingUnlockHandler::default());
        client.register_unlock_handler(handler.clone());

        initialize_user_crypto(&client, master_password_unlock_request(TEST_USER_PASSWORD))
            .await
            .unwrap();

        assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_make_user_tde_registration() {
        let user_id = UserId::new_v4();
        let email = "test@bitwarden.com";
        let kdf = Kdf::PBKDF2 {
            iterations: NonZeroU32::new(600_000).expect("valid iteration count"),
        };

        // Generate a mock organization public key for TDE enrollment
        let org_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let org_public_key_der = org_key
            .to_public_key()
            .to_der()
            .expect("valid public key DER");
        let org_public_key = B64::from(org_public_key_der.as_ref().to_vec());

        // Create a client and generate TDE registration keys
        let registration_client = Client::new_test(None);
        let make_keys_response = registration_client
            .crypto()
            .make_user_tde_registration(org_public_key)
            .await
            .expect("TDE registration should succeed");

        // Initialize a new client using the TDE device key
        let unlock_client = Client::new_test(None);
        unlock_client
            .crypto()
            .initialize_user_crypto(InitUserCryptoRequest {
                user_id: Some(user_id),
                kdf_params: kdf,
                email: email.to_owned(),
                account_cryptographic_state: make_keys_response.account_cryptographic_state,
                method: InitUserCryptoMethod::DeviceKey {
                    device_key: make_keys_response
                        .trusted_device_keys
                        .device_key
                        .to_string(),
                    protected_device_private_key: make_keys_response
                        .trusted_device_keys
                        .protected_device_private_key,
                    device_protected_user_key: make_keys_response
                        .trusted_device_keys
                        .protected_user_key,
                },
                upgrade_token: None,
            })
            .await
            .expect("initializing user crypto with TDE device key should succeed");

        // Verify we can retrieve the user encryption key
        let retrieved_key = unlock_client
            .crypto()
            .get_user_encryption_key()
            .await
            .expect("should be able to get user encryption key");

        // The retrieved key should be a valid symmetric key
        let retrieved_symmetric_key = SymmetricCryptoKey::try_from(retrieved_key)
            .expect("retrieved key should be valid symmetric key");

        // Verify that the org key can decrypt the admin_reset_key UnsignedSharedKey
        // and that the decrypted key matches the user's encryption key
        #[expect(deprecated)]
        let decrypted_user_key = make_keys_response
            .reset_password_key
            .decapsulate_key_unsigned(&org_key)
            .expect("org key should be able to decrypt admin reset key");
        assert_eq!(
            retrieved_symmetric_key, decrypted_user_key,
            "decrypted admin reset key should match the user's encryption key"
        );
    }

    #[tokio::test]
    async fn test_make_user_key_connector_registration_success() {
        let user_id = UserId::new_v4();
        let email = "test@bitwarden.com";
        let registration_client = Client::new(None);

        let make_keys_response = make_user_key_connector_registration(&registration_client, false);
        assert!(make_keys_response.is_ok());
        let make_keys_response = make_keys_response.unwrap();

        // Initialize a new client using the key connector key
        let unlock_client = Client::new_test(None);
        unlock_client
            .crypto()
            .initialize_user_crypto(InitUserCryptoRequest {
                user_id: Some(user_id),
                kdf_params: Kdf::default_argon2(),
                email: email.to_owned(),
                account_cryptographic_state: make_keys_response.account_cryptographic_state,
                method: InitUserCryptoMethod::KeyConnector {
                    user_key: make_keys_response
                        .key_connector_key_wrapped_user_key
                        .clone(),
                    master_key: make_keys_response.key_connector_key.clone().into(),
                },
                upgrade_token: None,
            })
            .await
            .expect("initializing user crypto with key connector key should succeed");

        // Verify we can retrieve the user encryption key
        let retrieved_key = unlock_client
            .crypto()
            .get_user_encryption_key()
            .await
            .expect("should be able to get user encryption key");

        // The retrieved key should be a valid symmetric key
        let retrieved_symmetric_key = SymmetricCryptoKey::try_from(retrieved_key)
            .expect("retrieved key should be valid symmetric key");

        assert_eq!(retrieved_symmetric_key, make_keys_response.user_key);

        let decrypted_user_key = make_keys_response
            .key_connector_key
            .decrypt_user_key(make_keys_response.key_connector_key_wrapped_user_key);
        assert_eq!(retrieved_symmetric_key, decrypted_user_key.unwrap());
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_with_upgrade_token_upgrades_v1_to_v2() {
        let client1 = Client::init_test_account(test_bitwarden_com_account()).await;

        let expected_v2_key =
            SymmetricCryptoKey::try_from(TEST_VECTOR_USER_KEY_V2_B64.to_string()).unwrap();
        let upgrade_token = {
            let mut ctx = client1.internal.get_key_store().context_mut();
            let v2_key_id = ctx.add_local_symmetric_key(expected_v2_key.clone());
            V2UpgradeToken::create(SymmetricKeySlotId::User, v2_key_id, &ctx).unwrap()
        };

        let client2 = Client::new_test(None);
        init_v2_account_with_master_password_and_upgrade_token(
            &client2,
            UserId::new_v4(),
            upgrade_token,
        )
        .await;

        // The active user key must now be V2 and match the test-vector V2 key.
        let result_key =
            SymmetricCryptoKey::try_from(get_user_encryption_key(&client2).await.unwrap()).unwrap();
        assert!(
            matches!(result_key, SymmetricCryptoKey::XAes256GcmKey(_)),
            "User key should be upgraded to V2 after initialization with upgrade token"
        );
        assert_eq!(result_key, expected_v2_key);
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_with_upgrade_token_ignored_for_v2_key() {
        let dummy_token = {
            let key_store = KeyStore::<KeySlotIds>::default();
            let mut ctx = key_store.context_mut();
            let v1_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
            let v2_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);
            V2UpgradeToken::create(v1_id, v2_id, &ctx).unwrap()
        };

        let client = Client::new_test(None);
        initialize_user_crypto(
            &client,
            InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: Kdf::PBKDF2 {
                    iterations: 100_000.try_into().unwrap(),
                },
                email: "test@bitwarden.com".into(),
                account_cryptographic_state: WrappedAccountCryptographicState::V2 {
                    private_key: TEST_VECTOR_PRIVATE_KEY_V2.parse().unwrap(),
                    signing_key: TEST_VECTOR_SIGNING_KEY_V2.parse().unwrap(),
                    security_state: TEST_VECTOR_SECURITY_STATE_V2.parse().unwrap(),
                    signed_public_key: TEST_VECTOR_SIGNED_PUBLIC_KEY_V2.parse().unwrap(),
                },
                method: InitUserCryptoMethod::DecryptedKey {
                    decrypted_user_key: TEST_VECTOR_USER_KEY_V2_B64.to_string(),
                },
                upgrade_token: Some(dummy_token),
            },
        )
        .await
        .unwrap();

        // The upgrade token must have been ignored; the original V2 key must still be active
        let result_key =
            SymmetricCryptoKey::try_from(get_user_encryption_key(&client).await.unwrap()).unwrap();
        assert!(
            matches!(result_key, SymmetricCryptoKey::XAes256GcmKey(_)),
            "Upgrade token must be ignored for a V2 user key"
        );
        let expected_key =
            SymmetricCryptoKey::try_from(TEST_VECTOR_USER_KEY_V2_B64.to_string()).unwrap();
        assert_eq!(result_key, expected_key);
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_with_invalid_upgrade_token_fails() {
        // Token built with a different V1 key — decryption with the test account's V1 key fails.
        let mismatched_token = {
            let key_store = KeyStore::<KeySlotIds>::default();
            let mut ctx = key_store.context_mut();
            let wrong_v1_id = ctx.generate_symmetric_key();
            let v2_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);
            V2UpgradeToken::create(wrong_v1_id, v2_id, &ctx).unwrap()
        };

        let client = Client::new_test(None);
        let result = initialize_user_crypto(
            &client,
            InitUserCryptoRequest {
                upgrade_token: Some(mismatched_token),
                ..master_password_unlock_request(TEST_USER_PASSWORD)
            },
        )
        .await;

        assert!(
            matches!(result, Err(EncryptionSettingsError::InvalidUpgradeToken)),
            "Initialization with a mismatched upgrade token should fail"
        );
    }

    #[tokio::test]
    async fn test_initialize_user_local_data_key_sets_local_user_data_key_equal_to_user_key() {
        let client = Client::init_test_account(test_bitwarden_com_account_v2()).await;
        initialize_user_local_data_key(&client)
            .await
            .expect("initialize_user_local_data_key should succeed");

        // Verify LocalUserData key equals the User key: data encrypted with User
        // must be decryptable with LocalUserData.
        let key_store = client.internal.get_key_store();
        let mut ctx = key_store.context_mut();
        let plaintext = "test";
        let ciphertext = plaintext
            .encrypt(&mut ctx, SymmetricKeySlotId::User)
            .expect("encryption with user key should succeed");
        let decrypted: String = ciphertext
            .decrypt(&mut ctx, SymmetricKeySlotId::LocalUserData)
            .expect("decryption with local user data key should succeed");
        assert_eq!(decrypted, plaintext);
    }

    #[tokio::test]
    async fn test_initialize_org_crypto_persists_org_keys() {
        use crate::{OrganizationId, client::persisted_state::OrganizationSharedKey};

        let client = Client::init_test_account(test_bitwarden_com_account()).await;

        let org_id: OrganizationId = "1bc9ac1e-f5aa-45f2-94bf-b181009709b8".parse().unwrap();

        let repo = client
            .internal
            .state_registry
            .get::<OrganizationSharedKey>()
            .expect("OrganizationSharedKey repository should be available");

        let persisted = repo
            .get(org_id)
            .await
            .expect("repository get should not fail");

        let entry = persisted.expect("org key should be persisted after initialize_org_crypto");
        assert_eq!(entry.org_id, org_id);
    }

    /// Encapsulate a new provider key to the client's user public key.
    fn make_provider_shared_key(client: &Client) -> UnsignedSharedKey {
        let key_store = client.internal.get_key_store();
        let mut ctx = key_store.context_mut();
        let public_key = ctx
            .get_public_key(PrivateKeySlotId::UserPrivateKey)
            .unwrap();
        let provider_key = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);
        UnsignedSharedKey::encapsulate(
            provider_key,
            &public_key,
            UnsignedSharedKeyNamespace::ProviderKey,
            &ctx,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn test_initialize_org_crypto_persists_provider_keys() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let old_provider_id = ProviderId::new_v4();
        let new_provider_id = ProviderId::new_v4();

        for provider_id in [old_provider_id, new_provider_id] {
            initialize_org_crypto(
                &client,
                InitOrgCryptoRequest {
                    organization_keys: HashMap::new(),
                    provider_keys: Some(HashMap::from([(
                        provider_id,
                        make_provider_shared_key(&client),
                    )])),
                },
            )
            .await
            .unwrap();
        }

        let persisted = client
            .internal
            .state_registry
            .get::<ProviderSharedKey>()
            .unwrap()
            .list()
            .await
            .unwrap();
        let persisted_ids: Vec<_> = persisted.iter().map(|k| k.provider_id).collect();
        assert_eq!(
            persisted_ids,
            vec![new_provider_id],
            "Providers the user has left should be dropped"
        );
        assert!(
            client
                .internal
                .get_key_store()
                .context()
                .has_symmetric_key(SymmetricKeySlotId::Provider(new_provider_id))
        );
    }

    #[tokio::test]
    async fn test_initialize_org_crypto_without_provider_keys_keeps_persisted_provider_keys() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let provider_id = ProviderId::new_v4();
        initialize_org_crypto(
            &client,
            InitOrgCryptoRequest {
                organization_keys: HashMap::new(),
                provider_keys: Some(HashMap::from([(
                    provider_id,
                    make_provider_shared_key(&client),
                )])),
            },
        )
        .await
        .unwrap();

        initialize_org_crypto(
            &client,
            InitOrgCryptoRequest {
                organization_keys: HashMap::new(),
                provider_keys: None,
            },
        )
        .await
        .unwrap();

        let persisted = client
            .internal
            .state_registry
            .get::<ProviderSharedKey>()
            .unwrap()
            .get(provider_id)
            .await
            .unwrap();
        assert!(persisted.is_some());
    }

    #[test]
    fn test_init_org_crypto_request_provider_keys_default_to_none() {
        let req: InitOrgCryptoRequest = serde_json::from_str(r#"{"organizationKeys":{}}"#).unwrap();
        assert!(req.provider_keys.is_none());
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_persists_account_crypto_state() {
        use crate::client::persisted_state::ACCOUNT_CRYPTO_STATE;

        let account_crypto_state = WrappedAccountCryptographicState::V1 {
            private_key: TEST_ACCOUNT_PRIVATE_KEY.parse().unwrap(),
        };

        let client = Client::new_test(None);
        initialize_user_crypto(
            &client,
            InitUserCryptoRequest {
                account_cryptographic_state: account_crypto_state.clone(),
                ..master_password_unlock_request(TEST_USER_PASSWORD)
            },
        )
        .await
        .unwrap();

        let persisted = client
            .internal
            .state_registry
            .value::<ACCOUNT_CRYPTO_STATE>()
            .get()
            .await
            .expect("account crypto state should be persisted");

        assert_eq!(persisted, account_crypto_state);
    }

    #[tokio::test]
    async fn test_initialize_user_local_data_key_idempotent() {
        let client = Client::init_test_account(test_bitwarden_com_account_v2()).await;
        initialize_user_local_data_key(&client)
            .await
            .expect("first initialization should succeed");

        // Encrypt something with the key established on the first call.
        let ciphertext = {
            let key_store = client.internal.get_key_store();
            let mut ctx = key_store.context_mut();
            "test"
                .encrypt(&mut ctx, SymmetricKeySlotId::LocalUserData)
                .expect("encryption should succeed")
        };

        initialize_user_local_data_key(&client)
            .await
            .expect("second initialization should succeed");

        // The key must not have changed: data encrypted before the second call
        // must still be decryptable.
        let key_store = client.internal.get_key_store();
        let mut ctx = key_store.context_mut();
        let decrypted: String = ciphertext
            .decrypt(&mut ctx, SymmetricKeySlotId::LocalUserData)
            .expect("decryption after second initialization should succeed");
        assert_eq!(decrypted, "test");
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_rewraps_local_user_data_key_on_v1_to_v2_upgrade() {
        use crate::key_management::LocalUserDataKeyState;

        // Bootstrap a V1 client to materialize a V1-wrapped LocalUserDataKey state.
        let client_v1 = Client::init_test_account(test_bitwarden_com_account()).await;
        let user_id = UserId::new(uuid::uuid!("060000fb-0922-4dd3-b170-6e15cb5df8c8"));

        let v1_user_data_key = client_v1
            .platform()
            .state()
            .get::<LocalUserDataKeyState>()
            .unwrap()
            .get(user_id)
            .await
            .unwrap()
            .expect("V1 init should plant a LocalUserDataKey state");
        assert!(
            matches!(
                v1_user_data_key.wrapped_key,
                EncString::Aes256Cbc_HmacSha256_B64 { .. }
            ),
            "Initial local user data key should use be wrapped with a V1 user key"
        );

        // Encrypt a payload with the V1-derived LocalUserData key.
        let ciphertext = {
            let mut ctx = client_v1.internal.get_key_store().context_mut();
            "preserved data"
                .encrypt(&mut ctx, SymmetricKeySlotId::LocalUserData)
                .unwrap()
        };

        // Build an upgrade token from the V1 user key to a fresh V2 key.
        let v2_key = SymmetricCryptoKey::try_from(TEST_VECTOR_USER_KEY_V2_B64.to_string()).unwrap();
        let upgrade_token = {
            let mut ctx = client_v1.internal.get_key_store().context_mut();
            let v2_key_id = ctx.add_local_symmetric_key(v2_key.clone());
            V2UpgradeToken::create(SymmetricKeySlotId::User, v2_key_id, &ctx).unwrap()
        };

        // Plant the V1-wrapped state into a fresh client and run init with the upgrade token.
        let client_v2 = Client::new_test(None);
        let repo = client_v2
            .platform()
            .state()
            .get::<LocalUserDataKeyState>()
            .unwrap();
        repo.set(user_id, v1_user_data_key.clone()).await.unwrap();
        client_v2
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        client_v2
            .km_state_bridge()
            .set_v2_upgrade_token(&upgrade_token.clone())
            .await;

        init_v2_account_with_master_password_and_upgrade_token(&client_v2, user_id, upgrade_token)
            .await;

        // The persisted wrapped key must be sealed with the V2 user key.
        let rewrapped_state = repo
            .get(user_id)
            .await
            .unwrap()
            .expect("LocalUserDataKey state must remain present");
        assert!(
            matches!(
                rewrapped_state.wrapped_key,
                EncString::Cose_Encrypt0_B64 { .. }
            ),
            "Rewrapped key should be sealed with the V2 user key"
        );
        assert_ne!(rewrapped_state.wrapped_key, v1_user_data_key.wrapped_key);

        // Data encrypted before the upgrade must remain decryptable.
        let mut ctx = client_v2.internal.get_key_store().context_mut();
        let decrypted: String = ciphertext
            .decrypt(&mut ctx, SymmetricKeySlotId::LocalUserData)
            .expect("data encrypted before the upgrade should decrypt after rewrap");
        assert_eq!(decrypted, "preserved data");
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_creates_new_local_user_data_key_with_upgrade_token_and_no_existing_state()
     {
        use crate::key_management::LocalUserDataKeyState;

        // Build an upgrade token from a separate V1 client (no state will be planted from it).
        let helper = Client::init_test_account(test_bitwarden_com_account()).await;
        let v2_key = SymmetricCryptoKey::try_from(TEST_VECTOR_USER_KEY_V2_B64.to_string()).unwrap();
        let upgrade_token = {
            let mut ctx = helper.internal.get_key_store().context_mut();
            let v2_key_id = ctx.add_local_symmetric_key(v2_key.clone());
            V2UpgradeToken::create(SymmetricKeySlotId::User, v2_key_id, &ctx).unwrap()
        };

        // Fresh client with no planted LocalUserDataKey state.
        let user_id = UserId::new_v4();
        let client = Client::new_test(None);
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        client
            .km_state_bridge()
            .set_v2_upgrade_token(&upgrade_token.clone())
            .await;

        init_v2_account_with_master_password_and_upgrade_token(&client, user_id, upgrade_token)
            .await;

        // No existing state → standard fresh-init path: a new wrapped key sealed with V2.
        let new_state = client
            .platform()
            .state()
            .get::<LocalUserDataKeyState>()
            .unwrap()
            .get(user_id)
            .await
            .unwrap()
            .expect("LocalUserDataKey should be created on init");
        assert!(matches!(
            new_state.wrapped_key,
            EncString::Cose_Encrypt0_B64 { .. }
        ));
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_leaves_local_user_data_key_unchanged_without_upgrade_token()
     {
        use crate::key_management::LocalUserDataKeyState;

        // First V1 init plants a V1-wrapped state.
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let user_id = UserId::new(uuid::uuid!("060000fb-0922-4dd3-b170-6e15cb5df8c8"));
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));

        let repo = client
            .platform()
            .state()
            .get::<LocalUserDataKeyState>()
            .unwrap();
        let before = repo.get(user_id).await.unwrap().unwrap();

        // Re-run initialize_local_user_data_key_into_state; must skip idempotently.
        initialize_local_user_data_key_into_state(&client, user_id)
            .await
            .map_err(|_| "should succeed")
            .unwrap();

        let after = repo.get(user_id).await.unwrap().unwrap();
        assert_eq!(
            after.wrapped_key, before.wrapped_key,
            "without an upgrade token the wrapped key must not change"
        );
    }

    #[tokio::test]
    async fn test_initialize_user_crypto_does_not_rewrap_when_already_v2() {
        use crate::key_management::LocalUserDataKeyState;

        // V2 init plants a V2-wrapped state.
        let client = Client::init_test_account(test_bitwarden_com_account_v2()).await;
        let user_id = UserId::new(uuid::uuid!("060000fb-0922-4dd3-b170-6e15cb5df8c8"));
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));

        let repo = client
            .platform()
            .state()
            .get::<LocalUserDataKeyState>()
            .unwrap();
        let before = repo.get(user_id).await.unwrap().unwrap();
        assert!(matches!(
            before.wrapped_key,
            EncString::Cose_Encrypt0_B64 { .. }
        ));

        migrate_local_user_data_key_for_user_key_upgrade(&client, user_id)
            .await
            .map_err(|_| "should succeed")
            .unwrap();

        let after = repo.get(user_id).await.unwrap().unwrap();
        assert_eq!(
            after.wrapped_key, before.wrapped_key,
            "an already-V2-wrapped key must not be rewrapped"
        );
    }

    #[tokio::test]
    async fn test_make_user_password_registration() {
        let user_id = UserId::new_v4();
        let registration_client = Client::new(None);

        let make_keys_response = registration_client
            .crypto()
            .make_user_password_registration(
                TEST_USER_PASSWORD.to_string(),
                TEST_USER_EMAIL.to_string(),
            )
            .await
            .expect("user password registration should succeed");

        let unlock_client = Client::new_test(None);
        unlock_client
            .crypto()
            .initialize_user_crypto(InitUserCryptoRequest {
                user_id: Some(user_id),
                kdf_params: Kdf::default_argon2(),
                email: TEST_USER_EMAIL.to_string(),
                account_cryptographic_state: make_keys_response.account_cryptographic_state,
                method: InitUserCryptoMethod::MasterPasswordUnlock {
                    password: TEST_USER_PASSWORD.to_string(),
                    master_password_unlock: make_keys_response.master_password_unlock_data.clone(),
                },
                upgrade_token: None,
            })
            .await
            .expect("initializing user crypto with master password should succeed");

        let retrieved_key = unlock_client
            .crypto()
            .get_user_encryption_key()
            .await
            .expect("should be able to get user encryption key");

        let retrieved_symmetric_key = SymmetricCryptoKey::try_from(retrieved_key)
            .expect("retrieved key should be valid symmetric key");

        let master_key = MasterKey::derive(
            TEST_USER_PASSWORD,
            TEST_USER_EMAIL,
            &make_keys_response.master_password_unlock_data.kdf,
        )
        .expect("master key should derive");

        let decrypted_user_key = master_key
            .decrypt_user_key(
                make_keys_response
                    .master_password_unlock_data
                    .master_key_wrapped_user_key
                    .clone(),
            )
            .expect("should decrypt user key");

        assert_eq!(retrieved_symmetric_key, decrypted_user_key);
    }

    #[tokio::test]
    async fn test_is_pq_flag_enabled_follows_flag() {
        let client = Client::new(None);
        assert!(!is_pq_flag_enabled(&client).await);

        let flags = HashMap::from([("post-quantum-e2e-crypto-m1".into(), true)]);
        client.flags().load(flags).await;
        assert!(is_pq_flag_enabled(&client).await);
    }

    #[tokio::test]
    async fn test_make_user_password_registration_composite() {
        let registration_client = Client::new(None);
        let flags = HashMap::from([("post-quantum-e2e-crypto-m1".into(), true)]);
        registration_client.flags().load(flags).await;

        let make_keys_response = registration_client
            .crypto()
            .make_user_password_registration(
                TEST_USER_PASSWORD.to_string(),
                TEST_USER_EMAIL.to_string(),
            )
            .await
            .expect("user password registration should succeed");

        // The account public key is a composite ML-KEM COSE_Key.
        let public_key: B64 = make_keys_response
            .account_keys_request
            .account_public_key
            .expect("account public key present")
            .parse()
            .expect("account public key is base64");
        let public_key =
            PublicKey::from_encoded(public_key.as_bytes()).expect("account public key parses");
        assert_eq!(
            public_key.algorithm(),
            PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384
        );

        let unlock_client = Client::new_test(None);
        unlock_client
            .crypto()
            .initialize_user_crypto(InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: Kdf::default_argon2(),
                email: TEST_USER_EMAIL.to_string(),
                account_cryptographic_state: make_keys_response.account_cryptographic_state,
                method: InitUserCryptoMethod::MasterPasswordUnlock {
                    password: TEST_USER_PASSWORD.to_string(),
                    master_password_unlock: make_keys_response.master_password_unlock_data,
                },
                upgrade_token: None,
            })
            .await
            .expect("initializing user crypto with master password should succeed");

        let key_store = unlock_client.internal.get_key_store();
        let ctx = key_store.context();
        assert_eq!(
            ctx.get_public_key(PrivateKeySlotId::UserPrivateKey)
                .expect("user private key is set"),
            public_key
        );
    }
}
