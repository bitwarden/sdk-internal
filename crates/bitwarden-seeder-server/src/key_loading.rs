use std::sync::Arc;

use bitwarden_core::{
    OrganizationId, UserId,
    client::internal::InternalClient,
    key_management::{
        PrivateKeySlotId, SigningKeySlotId, SymmetricKeySlotId,
        account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::{EncString, SymmetricCryptoKey};
use thiserror::Error;

use crate::SeederClient;

/// Loads existing keys into the client. The other operations use the loaded keys.
///
/// Loading keys again replaces the earlier ones. A failed load does not change the loaded keys.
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
    /// The wrapped private key is malformed.
    #[error("The wrapped private key could not be parsed")]
    InvalidWrappedPrivateKey,
    /// The client already has another user id.
    #[error("The user key could not be loaded into the client of another user")]
    ClientBelongsToAnotherUser,
    /// The user key and the account keys belong to different user encryption versions.
    #[error("The account keys could not be used with a user key of another encryption version")]
    UserEncryptionVersionMismatch,
    /// The user key does not unwrap the account keys of the user.
    #[error("The account keys of the user could not be unwrapped with the user key")]
    UserAccountKeysUnwrapFailed,
    /// The organization key does not unwrap the account keys of the organization.
    #[error(
        "The account keys of the organization could not be unwrapped with the organization key"
    )]
    OrganizationAccountKeysUnwrapFailed,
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
    /// Loads the raw user key, base64 encoded, with the account keys of the user, and sets the
    /// user of the client.
    ///
    /// Load the user keys before any organization keys.
    pub async fn load_user_keys(
        &self,
        user_id: String,
        user_key: String,
        account_keys: UserAccountKeys,
    ) -> Result<(), KeyLoadingError> {
        let user_id: UserId = user_id
            .parse()
            .map_err(|_| KeyLoadingError::InvalidUserId)?;
        let user_key =
            SymmetricCryptoKey::try_from(user_key).map_err(|_| KeyLoadingError::InvalidUserKey)?;
        let account_cryptographic_state = account_keys.try_into()?;
        self.check_user_keys(&user_key, &account_cryptographic_state)?;

        self.internal
            .init_user_id(user_id)
            .await
            .map_err(|_| KeyLoadingError::ClientBelongsToAnotherUser)?;

        // The SDK sets the user key together with the account keys, and requires empty slots.
        self.drop_user_keys();
        self.internal
            .initialize_user_crypto_decrypted_key(user_key, account_cryptographic_state, &None)
            .expect("Checked keys and empty slots");
        Ok(())
    }

    /// Loads the raw organization key, base64 encoded, with the account keys of the organization.
    /// The client keeps the keys of its other organizations.
    ///
    /// The SDK encrypts ciphers only when the client has a user id, so a client without one gets a
    /// generated user id. Loading user keys fails after that.
    pub async fn load_organization_keys(
        &self,
        organization_id: String,
        organization_key: String,
        account_keys: OrganizationAccountKeys,
    ) -> Result<(), KeyLoadingError> {
        let organization_id = parse_organization_id(&organization_id)?;
        let organization_key = SymmetricCryptoKey::try_from(organization_key)
            .map_err(|_| KeyLoadingError::InvalidOrganizationKey)?;
        let OrganizationAccountKeys::V1 {
            wrapped_private_key,
        } = account_keys;
        let wrapped_private_key = parse_wrapped_private_key(&wrapped_private_key)?;

        {
            let mut ctx = self.internal.get_key_store().context_mut();
            let organization_key = ctx.add_local_symmetric_key(organization_key);
            let private_key = ctx
                .unwrap_private_key(organization_key, &wrapped_private_key)
                .map_err(|_| KeyLoadingError::OrganizationAccountKeysUnwrapFailed)?;
            ctx.persist_private_key(private_key, PrivateKeySlotId::Organization(organization_id))
                .expect("Mutable context and local key");
            ctx.persist_symmetric_key(
                organization_key,
                SymmetricKeySlotId::Organization(organization_id),
            )
            .expect("Mutable context and local key");
        }

        if self.internal.get_user_id().is_none() {
            // This fails only if a concurrent call has set a user id, which is sufficient here.
            let _ = self.internal.init_user_id(UserId::new_v4()).await;
        }
        Ok(())
    }
}

impl KeyLoadingClient {
    /// The SDK returns one error for all causes, and accepts a V1 private key that does not unwrap.
    fn check_user_keys(
        &self,
        user_key: &SymmetricCryptoKey,
        account_cryptographic_state: &WrappedAccountCryptographicState,
    ) -> Result<(), KeyLoadingError> {
        let WrappedAccountCryptographicState::V1 { private_key } = account_cryptographic_state
        else {
            return Err(KeyLoadingError::UserEncryptionVersionMismatch);
        };
        if !matches!(user_key, SymmetricCryptoKey::Aes256CbcHmacKey(_)) {
            return Err(KeyLoadingError::UserEncryptionVersionMismatch);
        }

        let mut ctx = self.internal.get_key_store().context();
        let user_key = ctx.add_local_symmetric_key(user_key.clone());
        ctx.unwrap_private_key(user_key, private_key)
            .map(|_| ())
            .map_err(|_| KeyLoadingError::UserAccountKeysUnwrapFailed)
    }

    fn drop_user_keys(&self) {
        let mut ctx = self.internal.get_key_store().context_mut();
        ctx.drop_symmetric_key(SymmetricKeySlotId::User)
            .expect("Mutable context");
        ctx.drop_private_key(PrivateKeySlotId::UserPrivateKey)
            .expect("Mutable context");
        ctx.drop_signing_key(SigningKeySlotId::UserSigningKey)
            .expect("Mutable context");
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
    EncString::parse_strict(wrapped_private_key)
        .map_err(|_| KeyLoadingError::InvalidWrappedPrivateKey)
}
