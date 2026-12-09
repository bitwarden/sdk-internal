#![doc = include_str!("../README.md")]

bitwarden_commercial_marker::commercial_crate!();

use bitwarden_uuid::uuid_newtype;

mod device_approvals_client;
mod error;
mod models;

uuid_newtype!(pub AuthRequestId);

pub use device_approvals_client::{
    OrganizationDeviceApprovalsClient, OrganizationDeviceApprovalsClientExt,
};
pub use error::OrganizationDeviceApprovalsError;
pub use models::PendingAdminDeviceRequestView;
