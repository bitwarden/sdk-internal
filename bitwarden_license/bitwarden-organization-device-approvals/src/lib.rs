#![doc = include_str!("../README.md")]

bitwarden_commercial_marker::commercial_crate!();

mod device_approvals_client;
mod error;
mod member_user_key_seal;
mod models;

pub use device_approvals_client::{
    OrganizationDeviceApprovalsClient, OrganizationDeviceApprovalsClientExt,
};
pub use error::OrganizationDeviceApprovalsError;
pub use member_user_key_seal::{MemberUserKeySealError, MemberUserKeySealRequest};
pub use models::{AuthRequestId, PendingAdminDeviceRequestView};
