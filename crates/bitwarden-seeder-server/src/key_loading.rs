use std::sync::Arc;

use bitwarden_core::{
    OrganizationId, UserId,
    client::internal::InternalClient,
    key_management::{
        KeySlotIds, PrivateKeySlotId, SigningKeySlotId, SymmetricKeySlotId,
        account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::{EncString, KeyStoreContext, SymmetricCryptoKey, SymmetricKeyAlgorithm};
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
    /// The user key is not loaded.
    #[error("The user key could not be found")]
    MissingUserKey,
    /// The organization key is not loaded.
    #[error("The organization key could not be found")]
    MissingOrganizationKey,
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
    /// Loads the raw user key, base64 encoded, and sets the user of the client.
    ///
    /// Load the user key before any organization key. A different user key drops the account keys
    /// of the earlier one.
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
            .map_err(|_| KeyLoadingError::ClientBelongsToAnotherUser)?;

        let mut ctx = self.internal.get_key_store().context_mut();
        if replace_symmetric_key(&mut ctx, SymmetricKeySlotId::User, user_key) {
            drop_user_account_keys(&mut ctx);
        }

        Ok(())
    }

    /// Loads the account keys of the user. The user key must be loaded.
    pub fn load_user_account_keys(
        &self,
        account_keys: UserAccountKeys,
    ) -> Result<(), KeyLoadingError> {
        let UserAccountKeys::V1 {
            wrapped_private_key,
        } = account_keys;
        let private_key = parse_wrapped_private_key(&wrapped_private_key)?;

        let user_key = {
            let mut ctx = self.internal.get_key_store().context_mut();
            #[allow(deprecated)]
            let user_key = ctx
                .dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .map_err(|_| KeyLoadingError::MissingUserKey)?
                .clone();
            if !matches!(
                ctx.get_symmetric_key_algorithm(SymmetricKeySlotId::User),
                Ok(SymmetricKeyAlgorithm::Aes256CbcHmac)
            ) {
                return Err(KeyLoadingError::UserEncryptionVersionMismatch);
            }
            // The SDK accepts a V1 private key that does not unwrap, and then sets no private key.
            let _ = ctx
                .unwrap_private_key(SymmetricKeySlotId::User, &private_key)
                .map_err(|_| KeyLoadingError::UserAccountKeysUnwrapFailed)?;

            // The SDK sets the user key together with the account keys, and requires empty slots.
            drop_user_account_keys(&mut ctx);
            ctx.drop_symmetric_key(SymmetricKeySlotId::User)
                .expect("Mutable context");
            user_key
        };
        self.internal
            .initialize_user_crypto_decrypted_key(
                user_key,
                WrappedAccountCryptographicState::V1 { private_key },
                &None,
            )
            .expect("Checked account keys and empty slots");

        Ok(())
    }

    /// Loads the raw organization key, base64 encoded. The client keeps the keys of its other
    /// organizations. A different organization key drops the account keys of that organization.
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
            // This fails only if a concurrent call has set a user id, which is sufficient here.
            let _ = self.internal.init_user_id(UserId::new_v4()).await;
        }

        let mut ctx = self.internal.get_key_store().context_mut();
        if replace_symmetric_key(
            &mut ctx,
            SymmetricKeySlotId::Organization(organization_id),
            organization_key,
        ) {
            ctx.drop_private_key(PrivateKeySlotId::Organization(organization_id))
                .expect("Mutable context");
        }

        Ok(())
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
        let organization_key = SymmetricKeySlotId::Organization(organization_id);

        let mut ctx = self.internal.get_key_store().context_mut();
        if !ctx.has_symmetric_key(organization_key) {
            return Err(KeyLoadingError::MissingOrganizationKey);
        }
        let private_key = ctx
            .unwrap_private_key(organization_key, &wrapped_private_key)
            .map_err(|_| KeyLoadingError::OrganizationAccountKeysUnwrapFailed)?;
        ctx.persist_private_key(private_key, PrivateKeySlotId::Organization(organization_id))
            .expect("Mutable context and unwrapped key");

        Ok(())
    }
}

/// Returns whether the key is different from the one that the slot had.
fn replace_symmetric_key(
    ctx: &mut KeyStoreContext<KeySlotIds>,
    slot: SymmetricKeySlotId,
    key: SymmetricCryptoKey,
) -> bool {
    #[allow(deprecated)]
    let is_different = ctx
        .dangerous_get_symmetric_key(slot)
        .map_or(true, |current_key| *current_key != key);
    let key = ctx.add_local_symmetric_key(key);
    ctx.persist_symmetric_key(key, slot)
        .expect("Mutable context and local key");
    is_different
}

fn drop_user_account_keys(ctx: &mut KeyStoreContext<KeySlotIds>) {
    ctx.drop_private_key(PrivateKeySlotId::UserPrivateKey)
        .expect("Mutable context");
    ctx.drop_signing_key(SigningKeySlotId::UserSigningKey)
        .expect("Mutable context");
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
