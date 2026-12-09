use bitwarden_core::Client;

/// Client for an organization admin's device approval operations.
#[derive(Clone)]
#[bitwarden_ffi::wasm_object]
pub struct OrganizationDeviceApprovalsClient {}

/// Extension trait that exposes [`OrganizationDeviceApprovalsClient`] on [`Client`].
pub trait OrganizationDeviceApprovalsClientExt {
    /// Returns an [`OrganizationDeviceApprovalsClient`] backed by this client.
    fn device_approvals(&self) -> OrganizationDeviceApprovalsClient;
}

impl OrganizationDeviceApprovalsClientExt for Client {
    fn device_approvals(&self) -> OrganizationDeviceApprovalsClient {
        OrganizationDeviceApprovalsClient {}
    }
}
