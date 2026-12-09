use std::sync::Arc;

use bitwarden_api_api::models::OrganizationUserBulkRequestModel;
use bitwarden_core::{
    ApiError, Client, FromClient, MissingFieldError, NotAuthenticatedError, OrganizationId,
    client::{ApiConfigurations, FromClientPart},
    key_management::{KeySlotIds, MasterPasswordError},
};
use bitwarden_crypto::KeyStore;
use bitwarden_error::bitwarden_error;
use bitwarden_organization_crypto::{
    account_recovery::{
        AccountRecoveryMakeError, AccountRecoveryMakeUntrustedError, AccountRecoveryParseError,
        AccountRecoveryUnsealError,
    },
    organization_private_key::OrganizationPrivateKeyUnwrapError,
};
use bitwarden_organizations::OrganizationUserId;
use thiserror::Error;
use uuid::Uuid;

use crate::{DirectOrganizationInvite, OrganizationUserBulkResponse};

/// Errors returned from [`OrganizationUsersManagementClient`] operations.
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum OrganizationUsersManagementError {
    /// The request failed as a whole.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// A required field was missing from the server response.
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    /// No user is signed in, so the member enrolling cannot be identified.
    #[error(transparent)]
    NotAuthenticated(#[from] NotAuthenticatedError),
    /// The organization's public key is not valid base64, or not a valid public key.
    #[error("The organization's public key is malformed")]
    InvalidOrganizationPublicKey,
    /// The member's master password unlock data is not available, so the master password hash
    /// cannot be derived.
    #[error("The master password unlock data is unavailable")]
    MissingMasterPasswordUnlockData,
    /// Deriving the master password hash failed.
    #[error(transparent)]
    MasterPassword(#[from] MasterPasswordError),
    /// The member's user key could not be encapsulated to the organization's public key, which the
    /// member trusted by confirming its fingerprint phrase. A phrase that does not match the key
    /// the server returned fails here.
    #[error(transparent)]
    AccountRecoveryMake(#[from] AccountRecoveryMakeError),
    /// The member's user key could not be encapsulated to the organization's public key, which was
    /// used without being verified.
    #[error(transparent)]
    AccountRecoveryMakeUntrusted(#[from] AccountRecoveryMakeUntrustedError),
    /// The organization key is not in the key store, so the organization's private key cannot be
    /// unwrapped to recover a member's account.
    #[error("The organization key is not available")]
    OrganizationKeyMissing,
    /// The organization's private key from the server could not be unwrapped with the
    /// organization key, because it is corrupt or was wrapped with a different organization key.
    #[error(transparent)]
    OrganizationPrivateKeyUnwrap(#[from] OrganizationPrivateKeyUnwrapError),
    /// The member's account recovery key from the server is in no known format.
    #[error(transparent)]
    AccountRecoveryParse(#[from] AccountRecoveryParseError),
    /// The member's account recovery key could not be opened with the organization's private key,
    /// because it is corrupt or was encapsulated to a different organization key pair.
    #[error(transparent)]
    AccountRecoveryUnseal(#[from] AccountRecoveryUnsealError),
    /// A cryptographic operation failed.
    #[error(transparent)]
    Crypto(#[from] bitwarden_crypto::CryptoError),
}

/// Client for administering the members of an organization.
#[bitwarden_ffi::wasm_object]
pub struct OrganizationUsersManagementClient {
    pub(crate) client: Client,
    pub(crate) key_store: KeyStore<KeySlotIds>,
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

#[bitwarden_ffi::wasm_export]
impl OrganizationUsersManagementClient {
    /// Sends invites to the given staged members, promoting them to invited and consuming a seat.
    ///
    /// Returns an `Err` if the entire request fails. Otherwise returns `Ok` containing success or
    /// failure information for each member.
    pub async fn send_staged_invites(
        &self,
        organization_id: OrganizationId,
        organization_user_ids: Vec<OrganizationUserId>,
    ) -> Result<Vec<OrganizationUserBulkResponse>, OrganizationUsersManagementError> {
        let response = self
            .api_configurations
            .api_client
            .organization_users_api()
            .send_invite_to_staged_users(
                organization_id.into(),
                Some(bulk_request(organization_user_ids)),
            )
            .await?;

        // A missing list is treated as empty, matching how the clients parse list responses.
        response
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|row| OrganizationUserBulkResponse::try_from(row).map_err(Into::into))
            .collect()
    }

    /// Re-sends the invitation email to the given invited members.
    ///
    /// Returns an `Err` if the entire request fails. Otherwise returns `Ok` containing success or
    /// failure information for each member.
    pub async fn bulk_reinvite(
        &self,
        organization_id: OrganizationId,
        organization_user_ids: Vec<OrganizationUserId>,
    ) -> Result<Vec<OrganizationUserBulkResponse>, OrganizationUsersManagementError> {
        let response = self
            .api_configurations
            .api_client
            .organization_users_api()
            .bulk_reinvite(
                organization_id.into(),
                Some(bulk_request(organization_user_ids)),
            )
            .await?;

        // A missing list is treated as empty, matching how the clients parse list responses.
        response
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|row| OrganizationUserBulkResponse::try_from(row).map_err(Into::into))
            .collect()
    }

    /// Gives the given members access to Secrets Manager.
    ///
    /// Returns an `Err` if the entire request fails. Otherwise returns `Ok` containing success or
    /// failure information for each member.
    pub async fn bulk_enable_secrets_manager(
        &self,
        organization_id: OrganizationId,
        organization_user_ids: Vec<OrganizationUserId>,
    ) -> Result<Vec<OrganizationUserBulkResponse>, OrganizationUsersManagementError> {
        let response = self
            .api_configurations
            .api_client
            .organization_users_api()
            .bulk_enable_secrets_manager_v_next(
                &Uuid::from(organization_id).to_string(),
                Some(bulk_request(organization_user_ids)),
            )
            .await?;

        // A missing list is treated as empty, matching how the clients parse list responses.
        response
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|row| OrganizationUserBulkResponse::try_from(row).map_err(Into::into))
            .collect()
    }

    /// Gives the given members access to Privileged Access Management.
    ///
    /// Returns an `Err` if the entire request fails. Otherwise returns `Ok` containing success or
    /// failure information for each member.
    pub async fn bulk_enable_pam(
        &self,
        organization_id: OrganizationId,
        organization_user_ids: Vec<OrganizationUserId>,
    ) -> Result<Vec<OrganizationUserBulkResponse>, OrganizationUsersManagementError> {
        let response = self
            .api_configurations
            .api_client
            .organization_users_api()
            .bulk_enable_pam_v_next(
                &Uuid::from(organization_id).to_string(),
                Some(bulk_request(organization_user_ids)),
            )
            .await?;

        // A missing list is treated as empty, matching how the clients parse list responses.
        response
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|row| OrganizationUserBulkResponse::try_from(row).map_err(Into::into))
            .collect()
    }

    /// Accepts a direct invitation to join an organization.
    pub async fn accept_direct_invite(
        &self,
        invite: DirectOrganizationInvite,
    ) -> Result<(), OrganizationUsersManagementError> {
        match invite {
            DirectOrganizationInvite::ExistingOrganization { .. } => {
                self.accept_existing_organization(invite).await
            }
            DirectOrganizationInvite::PendingOrganization { .. } => {
                self.accept_pending_organization(invite).await
            }
        }
    }

    /// Re-sends the invitation email to a single invited member.
    pub async fn reinvite(
        &self,
        organization_id: OrganizationId,
        organization_user_id: OrganizationUserId,
    ) -> Result<(), OrganizationUsersManagementError> {
        self.api_configurations
            .api_client
            .organization_users_api()
            .reinvite(organization_id.into(), organization_user_id.into())
            .await?;

        Ok(())
    }
}

impl OrganizationUsersManagementClient {
    /// Accepts an invite to an organization that has already been initialized.
    async fn accept_existing_organization(
        &self,
        _invite: DirectOrganizationInvite,
    ) -> Result<(), OrganizationUsersManagementError> {
        todo!("implemented in a follow-on ticket")
    }

    /// Accepts an invite to an organization that has not yet been initialized.
    async fn accept_pending_organization(
        &self,
        _invite: DirectOrganizationInvite,
    ) -> Result<(), OrganizationUsersManagementError> {
        todo!("implemented in a follow-on ticket")
    }
}

/// Builds the request body shared by the bulk member endpoints.
fn bulk_request(
    organization_user_ids: Vec<OrganizationUserId>,
) -> OrganizationUserBulkRequestModel {
    OrganizationUserBulkRequestModel::new(
        organization_user_ids.into_iter().map(Into::into).collect(),
    )
}

/// Extension trait exposing [`OrganizationUsersManagementClient`] on [`Client`].
pub trait OrganizationUsersManagementClientExt {
    /// Organization member administration operations.
    fn organization_users_management(&self) -> OrganizationUsersManagementClient;
}

// Implemented by hand rather than derived, because `Client` is not a `FromClientPart` and the
// enrollment operations need it for the signed-in user's id and the state bridge.
impl FromClient for OrganizationUsersManagementClient {
    fn from_client(client: &Client) -> Self {
        Self {
            client: client.clone(),
            key_store: FromClientPart::get_part(client),
            api_configurations: FromClientPart::get_part(client),
        }
    }
}

impl OrganizationUsersManagementClientExt for Client {
    fn organization_users_management(&self) -> OrganizationUsersManagementClient {
        OrganizationUsersManagementClient::from_client(self)
    }
}
