use bitwarden_core::{
    OrganizationId,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::{KeyStore, PublicKey, UnsignedSharedKey, UnsignedSharedKeyNamespace};
use bitwarden_organization_crypto::{
    account_recovery::AccountRecovery, organization_shared_key::OrganizationSharedKey,
};
use thiserror::Error;

use crate::SeederClient;

/// Shares the loaded keys with other accounts and organizations.
///
/// The caller supplies the public keys, and the client does not verify who they belong to.
#[derive(uniffi::Object)]
pub struct KeySharingClient {
    key_store: KeyStore<KeySlotIds>,
}

/// Errors that can occur when sharing keys.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum KeySharingError {
    /// The client has no user key.
    #[error("The user keys must be loaded first")]
    MissingUserKey,
    /// The client has no key for the organization.
    #[error("The organization keys must be loaded first")]
    MissingOrganizationKey,
    /// The SDK could not encapsulate the key to the public key.
    #[error("The key could not be encapsulated to the public key")]
    EncapsulationFailed,
}

#[uniffi::export]
impl SeederClient {
    /// Key sharing operations.
    pub fn key_sharing(&self) -> KeySharingClient {
        KeySharingClient {
            key_store: self.0.internal.get_key_store().clone(),
        }
    }
}

#[uniffi::export]
impl KeySharingClient {
    /// Shares the organization key with a member. The server stores the result as the key of the
    /// membership.
    pub fn share_organization_key_with_member(
        &self,
        organization_id: OrganizationId,
        member_public_key: PublicKey,
    ) -> Result<String, KeySharingError> {
        let organization_key = SymmetricKeySlotId::Organization(organization_id);
        let ctx = self.key_store.context();
        if !ctx.has_symmetric_key(organization_key) {
            return Err(KeySharingError::MissingOrganizationKey);
        }

        OrganizationSharedKey::make_untrusted(organization_key, &member_public_key, &ctx)
            .map(|shared_key| String::from(&shared_key))
            .map_err(|_| KeySharingError::EncapsulationFailed)
    }

    /// Shares the user key with an organization for account recovery. The server stores the result
    /// as the reset password key of the membership.
    pub fn share_user_key_for_account_recovery(
        &self,
        organization_public_key: PublicKey,
    ) -> Result<String, KeySharingError> {
        let ctx = self.key_store.context();
        if !ctx.has_symmetric_key(SymmetricKeySlotId::User) {
            return Err(KeySharingError::MissingUserKey);
        }

        AccountRecovery::make_untrusted(SymmetricKeySlotId::User, &organization_public_key, &ctx)
            .map(|account_recovery| String::from(&account_recovery))
            .map_err(|_| KeySharingError::EncapsulationFailed)
    }

    /// Shares the user key of the grantor with an emergency access grantee.
    pub fn share_user_key_for_emergency_access(
        &self,
        grantee_public_key: PublicKey,
    ) -> Result<UnsignedSharedKey, KeySharingError> {
        let ctx = self.key_store.context();
        if !ctx.has_symmetric_key(SymmetricKeySlotId::User) {
            return Err(KeySharingError::MissingUserKey);
        }

        UnsignedSharedKey::encapsulate(
            SymmetricKeySlotId::User,
            &grantee_public_key,
            UnsignedSharedKeyNamespace::EmergencyAccess,
            &ctx,
        )
        .map_err(|_| KeySharingError::EncapsulationFailed)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::key_management::PrivateKeySlotId;

    use super::*;
    use crate::key_creation::tests::{client_with_new_account, load_new_organization};

    #[tokio::test]
    async fn shared_keys_open_with_the_private_key_of_the_recipient() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;
        let user_private_key = PrivateKeySlotId::UserPrivateKey;
        let organization_private_key = PrivateKeySlotId::Organization(organization_id);
        let mut ctx = client.0.internal.get_key_store().context();
        let user_public_key = ctx.get_public_key(user_private_key).unwrap();
        let organization_public_key = ctx.get_public_key(organization_private_key).unwrap();

        let key_sharing = client.key_sharing();
        let member_key = key_sharing
            .share_organization_key_with_member(organization_id, user_public_key.clone())
            .unwrap();
        let account_recovery_key = key_sharing
            .share_user_key_for_account_recovery(organization_public_key)
            .unwrap();
        let emergency_access_key = key_sharing
            .share_user_key_for_emergency_access(user_public_key)
            .unwrap();

        for (shared_key, private_key, namespace, expected_key) in [
            (
                member_key.parse().unwrap(),
                user_private_key,
                UnsignedSharedKeyNamespace::OrganizationKey,
                SymmetricKeySlotId::Organization(organization_id),
            ),
            (
                account_recovery_key.parse().unwrap(),
                organization_private_key,
                UnsignedSharedKeyNamespace::AccountRecovery,
                SymmetricKeySlotId::User,
            ),
            (
                emergency_access_key,
                user_private_key,
                UnsignedSharedKeyNamespace::EmergencyAccess,
                SymmetricKeySlotId::User,
            ),
        ] {
            let shared_key: UnsignedSharedKey = shared_key;
            let opened_key = shared_key
                .decapsulate(private_key, namespace, &mut ctx)
                .unwrap();
            #[expect(deprecated)]
            let (opened_key, expected_key) = (
                ctx.dangerous_get_symmetric_key(opened_key).unwrap(),
                ctx.dangerous_get_symmetric_key(expected_key).unwrap(),
            );
            assert_eq!(opened_key, expected_key);
        }
    }
}
