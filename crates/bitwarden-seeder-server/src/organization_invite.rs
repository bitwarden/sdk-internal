use bitwarden_core::key_management::KeySlotIds;
use bitwarden_crypto::{EncString, KeyStore, SymmetricCryptoKey};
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
    /// The organization key is not a valid base64-encoded symmetric key.
    #[error("The organization key could not be parsed")]
    InvalidOrganizationKey,
    /// The wrapped private key is not a valid encrypted string.
    #[error("The wrapped private key could not be parsed")]
    InvalidWrappedPrivateKey,
    /// The invite could not be created, for example because the organization key does not unwrap
    /// the private key.
    #[error("The organization invite could not be created")]
    InviteCreationFailed,
}

#[uniffi::export]
impl SeederClient {
    /// Organization invite link operations.
    pub fn organization_invite(&self) -> OrganizationInviteClient {
        OrganizationInviteClient {
            key_store: self.0.internal.get_key_store().clone(),
        }
    }
}

#[uniffi::export]
impl OrganizationInviteClient {
    /// Creates an invite with a new invite secret. The client can be locked.
    ///
    /// With `supports_confirmation`, the invitee can recover the organization key from the invite
    /// and confirm their own membership. Otherwise an administrator has to confirm the invitee.
    pub fn make_invite(
        &self,
        organization_key: String,
        wrapped_private_key: String,
        supports_confirmation: bool,
    ) -> Result<OrganizationInviteResponse, OrganizationInviteError> {
        let organization_key = SymmetricCryptoKey::try_from(organization_key)
            .map_err(|_| OrganizationInviteError::InvalidOrganizationKey)?;
        let wrapped_private_key: EncString = wrapped_private_key
            .parse()
            .map_err(|_| OrganizationInviteError::InvalidWrappedPrivateKey)?;

        let mut ctx = self.key_store.context();
        let organization_key = ctx.add_local_symmetric_key(organization_key);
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
    use bitwarden_crypto::{PublicKeyEncryptionAlgorithm, SymmetricKeyAlgorithm};
    use bitwarden_organization_crypto::invite::InviteSecret;

    use super::*;

    #[test]
    fn make_invite_returns_invite_that_the_secret_opens() {
        let client = SeederClient::new();
        let mut ctx = client.0.internal.get_key_store().context();
        let organization_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let organization_key_id = ctx.add_local_symmetric_key(organization_key.clone());
        let private_key_id = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let wrapped_private_key = ctx
            .wrap_private_key(organization_key_id, private_key_id)
            .unwrap();

        let response = client
            .organization_invite()
            .make_invite(
                organization_key.to_base64().to_string(),
                wrapped_private_key.to_string(),
                false,
            )
            .unwrap();

        let invite: Invite = response.invite.parse().unwrap();
        let invite_secret: InviteSecret = response.invite_secret.parse().unwrap();
        assert!(!invite.supports_confirmation());
        assert!(
            invite
                .unseal_invite_key_with_invite_secret(&invite_secret, &mut ctx)
                .is_ok()
        );
    }
}
