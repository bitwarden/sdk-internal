use std::sync::Arc;

use bitwarden_core::{
    OrganizationId, UserId,
    client::internal::InternalClient,
    key_management::{
        PrivateKeySlotId, SymmetricKeySlotId,
        account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::{CryptoError, EncString, SymmetricCryptoKey};
use thiserror::Error;

use crate::SeederClient;

/// Loads existing keys into the client. The other operations use the loaded keys.
#[derive(uniffi::Object)]
pub struct KeyLoadingClient {
    internal: Arc<InternalClient>,
}

/// The account keys of a user, by user encryption version.
#[derive(uniffi::Enum)]
pub enum UserAccountKeys {
    /// User encryption V1, which has only a private key.
    V1 {
        /// The private key of the user, wrapped by the user key.
        wrapped_private_key: String,
    },
}

/// The account keys of an organization, by version.
#[derive(uniffi::Enum)]
pub enum OrganizationAccountKeys {
    /// The organization has only a private key.
    V1 {
        /// The private key of the organization, wrapped by the organization key.
        wrapped_private_key: String,
    },
}

/// Errors that can occur when loading keys.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum KeyLoadingError {
    /// The user id is not a valid UUID.
    #[error("The user id could not be parsed")]
    InvalidUserId,
    /// The organization id is not a valid UUID.
    #[error("The organization id could not be parsed")]
    InvalidOrganizationId,
    /// The user key is not a valid base64-encoded symmetric key.
    #[error("The user key could not be parsed")]
    InvalidUserKey,
    /// The organization key is not a valid base64-encoded symmetric key.
    #[error("The organization key could not be parsed")]
    InvalidOrganizationKey,
    /// The wrapped private key is not a valid encrypted string.
    #[error("The wrapped private key could not be parsed")]
    InvalidWrappedPrivateKey,
    /// The user key could not be loaded, for example because the client has another user id.
    #[error("The user key could not be loaded")]
    UserKeyLoadFailed,
    /// The account keys of the user could not be loaded, for example because the user key is not
    /// loaded or does not unwrap them, or because the client already has account keys.
    #[error("The account keys of the user could not be loaded")]
    UserAccountKeysLoadFailed,
    /// The organization key could not be loaded.
    #[error("The organization key could not be loaded")]
    OrganizationKeyLoadFailed,
    /// The account keys of the organization could not be loaded, for example because the
    /// organization key is not loaded or does not unwrap them.
    #[error("The account keys of the organization could not be loaded")]
    OrganizationAccountKeysLoadFailed,
}

#[uniffi::export]
impl SeederClient {
    /// Key loading operations.
    pub fn key_loading(&self) -> KeyLoadingClient {
        KeyLoadingClient {
            internal: self.0.internal.clone(),
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl KeyLoadingClient {
    /// Loads the raw user key, base64 encoded, and sets the user of the client.
    ///
    /// Load the user key before any organization key.
    pub async fn load_user_key(
        &self,
        user_id: String,
        user_key: String,
    ) -> Result<(), KeyLoadingError> {
        let user_id: UserId = user_id
            .parse()
            .map_err(|_| KeyLoadingError::InvalidUserId)?;
        let user_key =
            SymmetricCryptoKey::try_from(user_key).map_err(|_| KeyLoadingError::InvalidUserKey)?;

        self.internal
            .init_user_id(user_id)
            .await
            .map_err(|_| KeyLoadingError::UserKeyLoadFailed)?;
        self.set_symmetric_key(SymmetricKeySlotId::User, user_key)
            .map_err(|_| KeyLoadingError::UserKeyLoadFailed)
    }

    /// Loads the account keys of the user. The user key must be loaded.
    pub fn load_user_account_keys(
        &self,
        account_keys: UserAccountKeys,
    ) -> Result<(), KeyLoadingError> {
        let account_cryptographic_state = account_keys.try_into()?;

        // The SDK sets the user key together with the account keys, and requires an empty slot.
        let user_key = self
            .take_user_key()
            .map_err(|_| KeyLoadingError::UserAccountKeysLoadFailed)?;
        if self
            .internal
            .initialize_user_crypto_decrypted_key(
                user_key.clone(),
                account_cryptographic_state,
                &None,
            )
            .is_err()
        {
            self.set_symmetric_key(SymmetricKeySlotId::User, user_key)
                .map_err(|_| KeyLoadingError::UserKeyLoadFailed)?;
            return Err(KeyLoadingError::UserAccountKeysLoadFailed);
        }

        // The SDK accepts a V1 private key that does not unwrap, and then sets no private key.
        if !self
            .internal
            .get_key_store()
            .context()
            .has_private_key(PrivateKeySlotId::UserPrivateKey)
        {
            return Err(KeyLoadingError::UserAccountKeysLoadFailed);
        }

        Ok(())
    }

    /// Loads the raw organization key, base64 encoded. The client keeps the keys of its other
    /// organizations.
    ///
    /// The SDK encrypts ciphers only when the client has a user id, so a client without one gets a
    /// generated user id. Loading a user key fails after that.
    pub async fn load_organization_key(
        &self,
        organization_id: String,
        organization_key: String,
    ) -> Result<(), KeyLoadingError> {
        let organization_id = parse_organization_id(&organization_id)?;
        let organization_key = SymmetricCryptoKey::try_from(organization_key)
            .map_err(|_| KeyLoadingError::InvalidOrganizationKey)?;

        if self.internal.get_user_id().is_none() {
            self.internal
                .init_user_id(UserId::new_v4())
                .await
                .map_err(|_| KeyLoadingError::OrganizationKeyLoadFailed)?;
        }
        self.set_symmetric_key(
            SymmetricKeySlotId::Organization(organization_id),
            organization_key,
        )
        .map_err(|_| KeyLoadingError::OrganizationKeyLoadFailed)
    }

    /// Loads the account keys of an organization. The organization key must be loaded.
    pub fn load_organization_account_keys(
        &self,
        organization_id: String,
        account_keys: OrganizationAccountKeys,
    ) -> Result<(), KeyLoadingError> {
        let organization_id = parse_organization_id(&organization_id)?;
        let OrganizationAccountKeys::V1 {
            wrapped_private_key,
        } = account_keys;
        let wrapped_private_key = parse_wrapped_private_key(&wrapped_private_key)?;

        let mut ctx = self.internal.get_key_store().context_mut();
        ctx.unwrap_private_key(
            SymmetricKeySlotId::Organization(organization_id),
            &wrapped_private_key,
        )
        .and_then(|private_key| {
            ctx.persist_private_key(private_key, PrivateKeySlotId::Organization(organization_id))
        })
        .map_err(|_| KeyLoadingError::OrganizationAccountKeysLoadFailed)
    }
}

impl KeyLoadingClient {
    fn set_symmetric_key(
        &self,
        slot: SymmetricKeySlotId,
        key: SymmetricCryptoKey,
    ) -> Result<(), CryptoError> {
        let mut ctx = self.internal.get_key_store().context_mut();
        let key = ctx.add_local_symmetric_key(key);
        ctx.persist_symmetric_key(key, slot)
    }

    fn take_user_key(&self) -> Result<SymmetricCryptoKey, CryptoError> {
        let mut ctx = self.internal.get_key_store().context_mut();
        #[allow(deprecated)]
        let user_key = ctx
            .dangerous_get_symmetric_key(SymmetricKeySlotId::User)?
            .clone();
        ctx.drop_symmetric_key(SymmetricKeySlotId::User)?;
        Ok(user_key)
    }
}

impl TryFrom<UserAccountKeys> for WrappedAccountCryptographicState {
    type Error = KeyLoadingError;

    fn try_from(account_keys: UserAccountKeys) -> Result<Self, Self::Error> {
        Ok(match account_keys {
            UserAccountKeys::V1 {
                wrapped_private_key,
            } => WrappedAccountCryptographicState::V1 {
                private_key: parse_wrapped_private_key(&wrapped_private_key)?,
            },
        })
    }
}

fn parse_organization_id(organization_id: &str) -> Result<OrganizationId, KeyLoadingError> {
    organization_id
        .parse()
        .map_err(|_| KeyLoadingError::InvalidOrganizationId)
}

fn parse_wrapped_private_key(wrapped_private_key: &str) -> Result<EncString, KeyLoadingError> {
    wrapped_private_key
        .parse()
        .map_err(|_| KeyLoadingError::InvalidWrappedPrivateKey)
}
