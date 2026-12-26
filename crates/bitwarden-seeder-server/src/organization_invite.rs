use bitwarden_core::{
    OrganizationId,
    key_management::{KeySlotIds, PrivateKeySlotId, SymmetricKeySlotId},
};
use bitwarden_crypto::KeyStore;
use bitwarden_organization_crypto::invite::Invite;
use thiserror::Error;

use crate::SeederClient;

/// Creates organization invite links.
#[derive(uniffi::Object)]
pub struct OrganizationInviteClient {
    key_store: KeyStore<KeySlotIds>,
}

/// The two parts of an organization invite link.
#[derive(uniffi::Record)]
pub struct OrganizationInviteResponse {
    /// The sealed invite, which the server stores.
    pub invite: String,
    /// The invite secret, which belongs in the URL fragment of the link. The server must not
    /// store it.
    pub invite_secret: String,
}

/// Errors that can occur when creating an organization invite.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum OrganizationInviteError {
    /// The organization id is not a valid UUID.
    #[error("The organization id could not be parsed")]
    InvalidOrganizationId,
    /// The organization key is not loaded.
    #[error("The organization key could not be found")]
    MissingOrganizationKey,
    /// The account keys of the organization are not loaded.
    #[error("The account keys of the organization could not be found")]
    MissingOrganizationAccountKeys,
    /// The SDK could not encrypt the invite with the loaded keys.
    #[error("The organization invite could not be created")]
    InviteCreationFailed,
}

#[uniffi::export]
impl SeederClient {
    /// Organization invite link operations. The organization key and the account keys of the
    /// organization must be loaded.
    pub fn organization_invite(&self) -> OrganizationInviteClient {
        OrganizationInviteClient {
            key_store: self.0.internal.get_key_store().clone(),
        }
    }
}

#[uniffi::export]
impl OrganizationInviteClient {
    /// Creates an invite with a new invite secret.
    ///
    /// With `supports_confirmation`, the invitee can recover the organization key from the invite
    /// and confirm their own membership. Otherwise an administrator has to confirm the invitee.
    pub fn make_invite(
        &self,
        organization_id: String,
        supports_confirmation: bool,
    ) -> Result<OrganizationInviteResponse, OrganizationInviteError> {
        let organization_id: OrganizationId = organization_id
            .parse()
            .map_err(|_| OrganizationInviteError::InvalidOrganizationId)?;
        let organization_key = SymmetricKeySlotId::Organization(organization_id);
        let private_key = PrivateKeySlotId::Organization(organization_id);

        let mut ctx = self.key_store.context();
        if !ctx.has_symmetric_key(organization_key) {
            return Err(OrganizationInviteError::MissingOrganizationKey);
        }
        if !ctx.has_private_key(private_key) {
            return Err(OrganizationInviteError::MissingOrganizationAccountKeys);
        }
        let wrapped_private_key = ctx
            .wrap_private_key(organization_key, private_key)
            .map_err(|_| OrganizationInviteError::InviteCreationFailed)?;
        let (invite_secret, mut invite) =
            Invite::make_for_private_key(organization_key, &wrapped_private_key, &mut ctx)
                .map_err(|_| OrganizationInviteError::InviteCreationFailed)?;

        if !supports_confirmation {
            invite.disable_confirmation();
        }

        Ok(OrganizationInviteResponse {
            invite: String::from(&invite),
            invite_secret: String::from(&invite_secret),
        })
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::UserId;
    use bitwarden_crypto::{
        PublicKeyEncryptionAlgorithm, SymmetricCryptoKey, SymmetricKeyAlgorithm,
    };
    use bitwarden_organization_crypto::invite::InviteSecret;

    use super::*;
    use crate::{OrganizationAccountKeys, UserAccountKeys};

    #[tokio::test]
    async fn invite_made_with_loaded_keys_opens_with_the_secret() {
        let client = SeederClient::new();
        let key_store = client.0.internal.get_key_store();
        let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let raw_key = key.to_base64().to_string();
        let wrapped_private_key = {
            let mut ctx = key_store.context();
            let key = ctx.add_local_symmetric_key(key);
            let private_key = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
            ctx.wrap_private_key(key, private_key).unwrap().to_string()
        };
        let organization_id = OrganizationId::new_v4().to_string();

        let key_loading = client.key_loading();
        key_loading
            .load_user_key(UserId::new_v4().to_string(), raw_key.clone())
            .await
            .unwrap();
        // The second load replaces the account keys.
        for _ in 0..2 {
            key_loading
                .load_user_account_keys(UserAccountKeys::V1 {
                    wrapped_private_key: wrapped_private_key.clone(),
                })
                .unwrap();
        }
        key_loading
            .load_organization_key(organization_id.clone(), raw_key)
            .await
            .unwrap();
        key_loading
            .load_organization_account_keys(
                organization_id.clone(),
                OrganizationAccountKeys::V1 {
                    wrapped_private_key,
                },
            )
            .unwrap();
        let response = client
            .organization_invite()
            .make_invite(organization_id, false)
            .unwrap();

        let invite: Invite = response.invite.parse().unwrap();
        let invite_secret: InviteSecret = response.invite_secret.parse().unwrap();
        assert!(!invite.supports_confirmation());
        assert!(
            invite
                .unseal_invite_key_with_invite_secret(&invite_secret, &mut key_store.context())
                .is_ok()
        );
    }
}
