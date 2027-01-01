use bitwarden_core::{
    auth::auth_client::AuthClient,
    key_management::{
        KeySlotIds, MasterPasswordAuthenticationData, MasterPasswordUnlockData,
        account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::{CryptoError, Kdf, KeyStore};
use thiserror::Error;

use crate::SeederClient;

/// Makes new keys.
///
/// The client does not keep the new keys. Load them with [`crate::KeyLoadingClient`] to use them.
#[derive(uniffi::Object)]
pub struct KeyCreationClient {
    auth: AuthClient,
    key_store: KeyStore<KeySlotIds>,
}

/// The input of a master password registration.
#[derive(uniffi::Record)]
pub struct MasterPasswordRegistrationRequest {
    /// The email address.
    pub email: String,
    /// The master password.
    pub master_password: String,
}

/// The keys of a new master password account with user encryption V1.
#[derive(uniffi::Record)]
pub struct V1MasterPasswordRegistrationResponse {
    /// The master password authentication data.
    pub master_password_authentication: MasterPasswordAuthenticationData,
    /// The master password unlock data.
    pub master_password_unlock: MasterPasswordUnlockData,
    /// The public key of the account.
    pub public_key: String,
    /// The account cryptographic state, which contains the wrapped private key.
    pub account_cryptographic_state: WrappedAccountCryptographicState,
    /// The raw user key, base64 encoded. A client never sends it to the server. The Seeder API
    /// returns it, and its callers pass it back to seed more data for the account.
    pub user_key: String,
}

/// Errors that can occur when making keys.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum KeyCreationError {
    /// The SDK does not accept the KDF settings. For PBKDF2, it accepts 5,000 iterations or more.
    #[error("The KDF settings must not be below the minimum")]
    InsufficientKdf,
    /// The SDK could not create or wrap the account keys.
    #[error("The account keys could not be created")]
    KeyCreationFailed,
    /// The new user key could not be unwrapped with the master password.
    #[error("The user key could not be unwrapped with the master password")]
    UserKeyUnwrapFailed,
}

#[uniffi::export]
impl SeederClient {
    /// Key creation operations.
    pub fn key_creation(&self) -> KeyCreationClient {
        KeyCreationClient {
            auth: self.0.auth(),
            key_store: self.0.internal.get_key_store().clone(),
        }
    }
}

#[uniffi::export]
impl KeyCreationClient {
    /// Makes the keys of a new master password account with user encryption V1.
    pub fn make_v1_master_password_registration(
        &self,
        request: MasterPasswordRegistrationRequest,
        kdf: Kdf,
    ) -> Result<V1MasterPasswordRegistrationResponse, KeyCreationError> {
        let MasterPasswordRegistrationRequest {
            email,
            master_password,
        } = request;
        // The clients send the salt in this form.
        let salt = email.trim().to_lowercase();

        let registration = self
            .auth
            .make_register_keys(salt.clone(), master_password.clone(), kdf.clone())
            .map_err(|error| match error {
                CryptoError::InsufficientKdfParameters => KeyCreationError::InsufficientKdf,
                _ => KeyCreationError::KeyCreationFailed,
            })?;

        let master_password_authentication = MasterPasswordAuthenticationData {
            kdf: kdf.clone(),
            salt: salt.clone(),
            master_password_authentication_hash: registration.master_password_hash,
        };
        let master_password_unlock = MasterPasswordUnlockData {
            kdf,
            master_key_wrapped_user_key: registration.encrypted_user_key,
            salt,
            contained_key_id: None,
        };

        // The registration returns the user key only in its wrapped form.
        let mut ctx = self.key_store.context();
        let user_key = master_password_unlock
            .unwrap_to_context(&master_password, &mut ctx)
            .map_err(|_| KeyCreationError::UserKeyUnwrapFailed)?;
        #[expect(deprecated)]
        let user_key = ctx
            .dangerous_get_symmetric_key(user_key)
            .expect("The key is in the context")
            .to_base64()
            .to_string();

        Ok(V1MasterPasswordRegistrationResponse {
            master_password_authentication,
            master_password_unlock,
            public_key: registration.keys.public.to_string(),
            account_cryptographic_state: WrappedAccountCryptographicState::V1 {
                private_key: registration.keys.private,
            },
            user_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use bitwarden_core::{UserId, key_management::PrivateKeySlotId};

    use super::*;

    #[tokio::test]
    async fn registered_v1_account_loads_with_the_returned_keys() {
        let client = SeederClient::new();
        let registration = client
            .key_creation()
            .make_v1_master_password_registration(
                MasterPasswordRegistrationRequest {
                    email: "owner@example.com".to_string(),
                    master_password: "asdfasdfasdf".to_string(),
                },
                Kdf::PBKDF2 {
                    iterations: NonZeroU32::new(5000).unwrap(),
                },
            )
            .unwrap();

        client
            .key_loading()
            .load_user_keys(
                UserId::new_v4(),
                registration.user_key,
                registration.account_cryptographic_state,
                false,
            )
            .await
            .unwrap();

        let ctx = client.0.internal.get_key_store().context();
        assert!(ctx.has_private_key(PrivateKeySlotId::UserPrivateKey));
    }

    #[test]
    fn registration_salt_is_the_normalized_email() {
        let registration = SeederClient::new()
            .key_creation()
            .make_v1_master_password_registration(
                MasterPasswordRegistrationRequest {
                    email: " Owner@Example.com ".to_string(),
                    master_password: "asdfasdfasdf".to_string(),
                },
                Kdf::PBKDF2 {
                    iterations: NonZeroU32::new(5000).unwrap(),
                },
            )
            .unwrap();

        assert_eq!(
            registration.master_password_authentication.salt,
            "owner@example.com"
        );
        assert_eq!(
            registration.master_password_unlock.salt,
            "owner@example.com"
        );
    }
}
