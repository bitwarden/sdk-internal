#![doc = include_str!("../README.md")]

bitwarden_commercial_marker::commercial_crate!();

mod device_approval_user_key;
mod device_approvals_client;
mod error;
mod models;

pub use device_approval_user_key::{DeviceApprovalUserKeyError, DeviceApprovalUserKeyRequest};
pub use device_approvals_client::{
    OrganizationDeviceApprovalsClient, OrganizationDeviceApprovalsClientExt,
};
pub use error::OrganizationDeviceApprovalsError;
pub use models::{AuthRequestId, PendingAdminDeviceRequestView};
