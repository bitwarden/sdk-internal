use std::sync::Arc;

use bitwarden_core::{Client, FromClient, OrganizationId, client::ApiConfigurations};

use crate::{OrganizationDeviceApprovalsError, PendingAdminDeviceRequest};

/// Client for an organization admin's device approval operations.
#[derive(Clone, FromClient)]
#[bitwarden_ffi::wasm_object]
pub struct OrganizationDeviceApprovalsClient {
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

#[bitwarden_ffi::wasm_export]
impl OrganizationDeviceApprovalsClient {
    /// Returns the organization's pending admin device requests, each with the fingerprint phrase
    /// worked out from the member's email and the device's public key.
    pub async fn list_pending_requests(
        &self,
        organization_id: OrganizationId,
    ) -> Result<Vec<PendingAdminDeviceRequest>, OrganizationDeviceApprovalsError> {
        let _ = (&self.api_configurations, organization_id);
        todo!()
    }
}

/// Extension trait that exposes [`OrganizationDeviceApprovalsClient`] on [`Client`].
pub trait OrganizationDeviceApprovalsClientExt {
    /// Returns an [`OrganizationDeviceApprovalsClient`] backed by this client.
    fn device_approvals(&self) -> OrganizationDeviceApprovalsClient;
}

impl OrganizationDeviceApprovalsClientExt for Client {
    fn device_approvals(&self) -> OrganizationDeviceApprovalsClient {
        OrganizationDeviceApprovalsClient::from_client(self)
    }
}

mod tests {
}