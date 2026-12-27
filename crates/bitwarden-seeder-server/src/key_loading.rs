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
/// Loading keys again replaces the earlier ones.
#[derive(uniffi::Object)]
pub struct KeyLoadingClient {
    internal: Arc<InternalClient>,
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
    /// The SDK rejected the user key or the account cryptographic state.
    #[error("The keys of the user could not be loaded")]
    UserKeysLoadFailed,
    /// The user key does not unwrap the private key of the user.
    #[error("The private key of the user could not be unwrapped with the user key")]
    UserPrivateKeyUnwrapFailed,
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
    /// Loads the raw user key, base64 encoded, with the account cryptographic state of the user,
    /// and sets the user of the client.
    ///
    /// Load the user keys before any organization keys.
    ///
    /// A V1 private key that the user key does not unwrap usually means that the user key is wrong,
    /// so it returns an error by default. Set `allow_unreadable_private_key` for an account that
    /// was seeded with a corrupted private key. The client then has no private key.
    #[uniffi::method(default(allow_unreadable_private_key = false))]
    pub async fn load_user_keys(
        &self,
        user_id: String,
        user_key: String,
        account_cryptographic_state: WrappedAccountCryptographicState,
        allow_unreadable_private_key: bool,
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

        // The SDK requires empty slots.
        self.drop_user_keys();
        self.internal
            .initialize_user_crypto_decrypted_key(user_key, account_cryptographic_state, &None)
            .map_err(|_| KeyLoadingError::UserKeysLoadFailed)?;

        // The SDK loads a V1 account without its private key if the key does not unwrap.
        let has_private_key = self
            .internal
            .get_key_store()
            .context()
            .has_private_key(PrivateKeySlotId::UserPrivateKey);
        if !has_private_key && !allow_unreadable_private_key {
            self.drop_user_keys();
            return Err(KeyLoadingError::UserPrivateKeyUnwrapFailed);
        }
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
            self.internal
                .init_user_id(UserId::new_v4())
                .await
                .expect("The client has no user id");
        }
        Ok(())
    }
}

impl KeyLoadingClient {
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

fn parse_organization_id(organization_id: &str) -> Result<OrganizationId, KeyLoadingError> {
    organization_id
        .parse()
        .map_err(|_| KeyLoadingError::InvalidOrganizationId)
}

fn parse_wrapped_private_key(wrapped_private_key: &str) -> Result<EncString, KeyLoadingError> {
    EncString::parse_strict(wrapped_private_key)
        .map_err(|_| KeyLoadingError::InvalidWrappedPrivateKey)
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{PublicKeyEncryptionAlgorithm, SymmetricKeyAlgorithm};

    use super::*;

    fn make_user_key() -> SymmetricCryptoKey {
        SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac)
    }

    async fn load_with_unreadable_private_key(
        client: &SeederClient,
        allow_unreadable_private_key: bool,
    ) -> Result<(), KeyLoadingError> {
        let private_key = {
            let mut ctx = client.0.internal.get_key_store().context();
            let other_user_key = ctx.add_local_symmetric_key(make_user_key());
            let private_key = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
            ctx.wrap_private_key(other_user_key, private_key).unwrap()
        };

        client
            .key_loading()
            .load_user_keys(
                UserId::new_v4().to_string(),
                make_user_key().to_base64().to_string(),
                WrappedAccountCryptographicState::V1 { private_key },
                allow_unreadable_private_key,
            )
            .await
    }

    #[tokio::test]
    async fn user_key_that_does_not_unwrap_the_private_key_is_not_loaded() {
        let client = SeederClient::new();

        let result = load_with_unreadable_private_key(&client, false).await;

        assert!(matches!(
            result,
            Err(KeyLoadingError::UserPrivateKeyUnwrapFailed)
        ));
        let ctx = client.0.internal.get_key_store().context();
        assert!(!ctx.has_symmetric_key(SymmetricKeySlotId::User));
    }

    #[tokio::test]
    async fn account_with_an_unreadable_private_key_loads_when_allowed() {
        let client = SeederClient::new();

        load_with_unreadable_private_key(&client, true)
            .await
            .unwrap();

        let ctx = client.0.internal.get_key_store().context();
        assert!(ctx.has_symmetric_key(SymmetricKeySlotId::User));
        assert!(!ctx.has_private_key(PrivateKeySlotId::UserPrivateKey));
    }
}
