use bitwarden_core::key_management::{
    KeySlotIds, MasterPasswordAuthenticationData, MasterPasswordError, MasterPasswordUnlockData,
};
use bitwarden_crypto::{Kdf, KeyStore};
use thiserror::Error;

use crate::SeederClient;

/// Changes the master password data of existing accounts. The user keys do not have to be loaded.
#[derive(uniffi::Object)]
pub struct MasterPasswordClient {
    key_store: KeyStore<KeySlotIds>,
}

/// The master password data of an account after a KDF change.
#[derive(uniffi::Record)]
pub struct KdfChangeResponse {
    /// The master password authentication data.
    pub master_password_authentication: MasterPasswordAuthenticationData,
    /// The master password unlock data. It contains the same user key as before the change.
    pub master_password_unlock: MasterPasswordUnlockData,
}

/// Errors that can occur when changing the KDF settings.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum KdfChangeError {
    /// The SDK does not accept the current or the new KDF settings. For PBKDF2, it accepts 5,000
    /// iterations or more.
    #[error("The KDF settings must not be below the minimum")]
    InsufficientKdf,
    /// The master password does not unwrap the current user key.
    #[error("The user key could not be unwrapped with the master password")]
    UserKeyUnwrapFailed,
    /// The SDK could not wrap the user key with the new KDF settings.
    #[error("The user key could not be wrapped with the new KDF settings")]
    UserKeyWrapFailed,
}

#[uniffi::export]
impl SeederClient {
    /// Master password operations.
    pub fn master_password(&self) -> MasterPasswordClient {
        MasterPasswordClient {
            key_store: self.0.internal.get_key_store().clone(),
        }
    }
}

#[uniffi::export]
impl MasterPasswordClient {
    /// Changes the KDF settings of an account. The master password and the user key stay the same.
    pub fn change_kdf(
        &self,
        master_password: String,
        current_unlock: MasterPasswordUnlockData,
        new_kdf: Kdf,
    ) -> Result<KdfChangeResponse, KdfChangeError> {
        let mut ctx = self.key_store.context();
        let user_key = current_unlock
            .unwrap_to_context(&master_password, &mut ctx)
            .map_err(|error| match error {
                MasterPasswordError::InvalidKdfConfiguration => KdfChangeError::InsufficientKdf,
                _ => KdfChangeError::UserKeyUnwrapFailed,
            })?;

        let salt = &current_unlock.salt;
        let master_password_authentication =
            MasterPasswordAuthenticationData::derive(&master_password, &new_kdf, salt)
                .map_err(|_| KdfChangeError::InsufficientKdf)?;
        let master_password_unlock =
            MasterPasswordUnlockData::derive(&master_password, &new_kdf, salt, user_key, &ctx)
                .map_err(|_| KdfChangeError::UserKeyWrapFailed)?;

        Ok(KdfChangeResponse {
            master_password_authentication,
            master_password_unlock,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use bitwarden_crypto::SymmetricKeyAlgorithm;

    use super::*;

    #[test]
    fn kdf_change_keeps_the_user_key() {
        let client = SeederClient::new();
        let mut ctx = client.0.internal.get_key_store().context();
        let user_key = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let pbkdf2 = |iterations| Kdf::PBKDF2 {
            iterations: NonZeroU32::new(iterations).unwrap(),
        };
        let current_unlock = MasterPasswordUnlockData::derive(
            "asdfasdfasdf",
            &pbkdf2(5000),
            "user@example.com",
            user_key,
            &ctx,
        )
        .unwrap();

        let response = client
            .master_password()
            .change_kdf("asdfasdfasdf".to_string(), current_unlock, pbkdf2(6000))
            .unwrap();

        assert_eq!(response.master_password_authentication.kdf, pbkdf2(6000));
        assert_eq!(response.master_password_unlock.kdf, pbkdf2(6000));
        let unwrapped_key = response
            .master_password_unlock
            .unwrap_to_context("asdfasdfasdf", &mut ctx)
            .unwrap();
        #[expect(deprecated)]
        let (unwrapped_key, user_key) = (
            ctx.dangerous_get_symmetric_key(unwrapped_key).unwrap(),
            ctx.dangerous_get_symmetric_key(user_key).unwrap(),
        );
        assert_eq!(unwrapped_key, user_key);
    }
}
