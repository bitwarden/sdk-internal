//! The key slot identifiers ([SymmetricKeySlotId], [PrivateKeySlotId], [SigningKeySlotId] and
//! [KeySlotIds]) are re-exported from [bitwarden_crypto::key_slots].

pub use bitwarden_crypto::key_slots::{
    KeySlotIds, PrivateKeySlotId, SigningKeySlotId, SymmetricKeySlotId,
};
use bitwarden_crypto::{EncString, KeyStore, SymmetricCryptoKey};

#[cfg(feature = "internal")]
pub mod account_cryptographic_state;
#[cfg(feature = "internal")]
pub mod crypto;
#[cfg(feature = "internal")]
mod crypto_client;
#[cfg(feature = "internal")]
pub use crypto_client::CryptoClient;

#[cfg(feature = "internal")]
mod keys_info;
#[cfg(feature = "internal")]
pub use keys_info::{KeyInfoAlgorithm, KeyInfoResponse, KeysInfoError, UserKeysInfoResponse};

#[cfg(feature = "internal")]
mod master_password;
#[cfg(feature = "internal")]
pub use master_password::{
    MasterPasswordAuthenticationData, MasterPasswordError, MasterPasswordUnlockData,
};
#[cfg(feature = "internal")]
mod security_state;
#[cfg(feature = "internal")]
pub use security_state::{
    BLOB_SECURITY_VERSION, MINIMUM_ENFORCE_ICON_URI_HASH_VERSION, SecurityState,
    SignedSecurityState,
};
#[cfg(feature = "internal")]
mod user_decryption;
use serde::{Deserialize, Serialize};
#[cfg(feature = "internal")]
pub use user_decryption::UserDecryptionData;
#[cfg(feature = "internal")]
mod v2_encrypted_migrations_grace_period_start;
#[cfg(feature = "internal")]
pub use v2_encrypted_migrations_grace_period_start::V2EncryptedMigrationsGracePeriodStart;
#[cfg(feature = "internal")]
mod v2_upgrade_token;
#[cfg(feature = "internal")]
pub use v2_upgrade_token::{V2UpgradeToken, V2UpgradeTokenError};
#[cfg(feature = "internal")]
mod webauthn_prf;
#[cfg(feature = "internal")]
pub use webauthn_prf::{WebAuthnPrfError, WebAuthnPrfUnlockData, WebAuthnPrfUnlockOption};

#[cfg(all(feature = "internal", feature = "wasm"))]
mod wasm_unlock_state;

#[cfg(feature = "internal")]
mod crypto_settings;
#[cfg(feature = "internal")]
pub(crate) use crypto_settings::CryptoSettings;

#[cfg(feature = "internal")]
mod pin_lock_system;
#[cfg(feature = "internal")]
pub use pin_lock_system::{PinLockSystem, PinLockType, PinUnlockStatus};

#[cfg(feature = "internal")]
mod local_user_data_key;
#[cfg(feature = "internal")]
mod local_user_data_key_state;

/// A temporary bridge to access KM-related state from within the SDK.
#[cfg(feature = "internal")]
pub mod state_bridge;

#[cfg(feature = "internal")]
mod unlock_handler;
#[cfg(feature = "internal")]
pub use unlock_handler::UnlockHandler;
#[cfg(feature = "internal")]
pub(crate) use unlock_handler::UnlockHandlers;

use crate::{OrganizationId, UserId};

/// Represents the local user data key, wrapped by user key.
/// This key is used to encrypt local user data (e.g., password generator history).
#[derive(Serialize, Deserialize, Debug, Clone)]
#[bitwarden_ffi::wasm_record]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct LocalUserDataKeyState {
    wrapped_key: EncString,
}

bitwarden_state::register_repository_item!(UserId => LocalUserDataKeyState, "LocalUserDataKey");

/// This is a helper function to create a test KeyStore with a single user key.
/// While this function is not marked as #[cfg(test)], it should only be used for testing purposes.
/// It's only public so that other crates can make use of it in their own tests.
pub fn create_test_crypto_with_user_key(key: SymmetricCryptoKey) -> KeyStore<KeySlotIds> {
    let store = KeyStore::default();

    #[allow(deprecated)]
    store
        .context_mut()
        .set_symmetric_key(SymmetricKeySlotId::User, key.clone())
        .expect("Mutable context");

    store
}

/// This is a helper function to create a test KeyStore with a single user key and an organization
/// key using the provided organization uuid. While this function is not marked as #[cfg(test)], it
/// should only be used for testing purposes. It's only public so that other crates can make use of
/// it in their own tests.
pub fn create_test_crypto_with_user_and_org_key(
    key: SymmetricCryptoKey,
    org_id: OrganizationId,
    org_key: SymmetricCryptoKey,
) -> KeyStore<KeySlotIds> {
    let store = KeyStore::default();

    #[allow(deprecated)]
    store
        .context_mut()
        .set_symmetric_key(SymmetricKeySlotId::User, key.clone())
        .expect("Mutable context");

    #[allow(deprecated)]
    store
        .context_mut()
        .set_symmetric_key(SymmetricKeySlotId::Organization(org_id), org_key.clone())
        .expect("Mutable context");

    store
}
