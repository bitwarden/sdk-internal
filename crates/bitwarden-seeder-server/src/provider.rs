use bitwarden_core::{
    OrganizationId,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::{
    EncString, KeyStore, PublicKey, SymmetricCryptoKey, UnsignedSharedKey,
    UnsignedSharedKeyNamespace,
};
use thiserror::Error;

use crate::SeederClient;

/// Operations with the key of one provider.
#[derive(uniffi::Object)]
pub struct ProviderClient {
    key_store: KeyStore<KeySlotIds>,
    provider_key: SymmetricCryptoKey,
}

/// Errors that can occur in provider operations.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum ProviderError {
    /// The provider key is not a valid base64-encoded symmetric key.
    #[error("The provider key could not be parsed")]
    InvalidProviderKey,
    /// The client has no key for the organization.
    #[error("The organization keys must be loaded first")]
    MissingOrganizationKey,
    /// The SDK could not encapsulate the provider key to the public key.
    #[error("The provider key could not be encapsulated to the public key")]
    EncapsulationFailed,
    /// The SDK could not wrap the organization key with the provider key.
    #[error("The organization key could not be wrapped with the provider key")]
    OrganizationKeyWrapFailed,
}

#[uniffi::export]
impl SeederClient {
    /// Operations of a provider. Takes the raw provider key, base64 encoded.
    pub fn provider(&self, provider_key: String) -> Result<ProviderClient, ProviderError> {
        Ok(ProviderClient {
            key_store: self.0.internal.get_key_store().clone(),
            provider_key: SymmetricCryptoKey::try_from(provider_key)
                .map_err(|_| ProviderError::InvalidProviderKey)?,
        })
    }
}

#[uniffi::export]
impl ProviderClient {
    /// Shares the provider key with a member of the provider. The public key is not verified.
    pub fn share_provider_key_with_member(
        &self,
        member_public_key: PublicKey,
    ) -> Result<UnsignedSharedKey, ProviderError> {
        let mut ctx = self.key_store.context();
        let provider_key = ctx.add_local_symmetric_key(self.provider_key.clone());

        UnsignedSharedKey::encapsulate(
            provider_key,
            &member_public_key,
            UnsignedSharedKeyNamespace::ProviderKey,
            &ctx,
        )
        .map_err(|_| ProviderError::EncapsulationFailed)
    }

    /// Wraps the key of a client organization with the provider key.
    pub fn wrap_organization_key(
        &self,
        organization_id: OrganizationId,
    ) -> Result<EncString, ProviderError> {
        let organization_key = SymmetricKeySlotId::Organization(organization_id);
        let mut ctx = self.key_store.context();
        if !ctx.has_symmetric_key(organization_key) {
            return Err(ProviderError::MissingOrganizationKey);
        }
        let provider_key = ctx.add_local_symmetric_key(self.provider_key.clone());

        ctx.wrap_symmetric_key(provider_key, organization_key)
            .map_err(|_| ProviderError::OrganizationKeyWrapFailed)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::key_management::PrivateKeySlotId;

    use super::*;
    use crate::key_creation::tests::{client_with_new_account, load_new_organization};

    #[tokio::test]
    async fn member_opens_the_organization_key_through_the_provider_key() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let mut ctx = client.0.internal.get_key_store().context();
        let member_public_key = ctx
            .get_public_key(PrivateKeySlotId::UserPrivateKey)
            .unwrap();

        let provider = client
            .provider(client.key_creation().make_provider_key())
            .unwrap();
        let shared_provider_key = provider
            .share_provider_key_with_member(member_public_key)
            .unwrap();
        let wrapped_organization_key = provider.wrap_organization_key(organization_id).unwrap();

        let provider_key = shared_provider_key
            .decapsulate(
                PrivateKeySlotId::UserPrivateKey,
                UnsignedSharedKeyNamespace::ProviderKey,
                &mut ctx,
            )
            .unwrap();
        let organization_key = ctx
            .unwrap_symmetric_key(provider_key, &wrapped_organization_key)
            .unwrap();
        #[expect(deprecated)]
        let (organization_key, expected_key) = (
            ctx.dangerous_get_symmetric_key(organization_key).unwrap(),
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::Organization(organization_id))
                .unwrap(),
        );
        assert_eq!(organization_key, expected_key);
    }
}
