use std::sync::Arc;

use bitwarden_api_api::models::OrganizationUserBulkRequestModel;
use bitwarden_core::{
    ApiError, Client, FromClient, MissingFieldError, OrganizationId, client::ApiConfigurations,
    key_management::KeySlotIds,
};
use bitwarden_crypto::KeyStore;
use bitwarden_error::bitwarden_error;
use bitwarden_organizations::OrganizationUserId;
use thiserror::Error;
use uuid::Uuid;

use crate::OrganizationUserBulkResponse;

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
}

/// Client for administering the members of an organization.
#[bitwarden_ffi::wasm_object]
#[derive(FromClient)]
pub struct OrganizationUsersManagementClient {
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

impl OrganizationUsersManagementClientExt for Client {
    fn organization_users_management(&self) -> OrganizationUsersManagementClient {
        OrganizationUsersManagementClient::from_client(self)
    }
}
