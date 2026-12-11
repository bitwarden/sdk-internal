#![doc = include_str!("../README.md")]

bitwarden_commercial_marker::commercial_crate!();

mod device_approvals_client;

pub use device_approvals_client::{
    OrganizationDeviceApprovalsClient, OrganizationDeviceApprovalsClientExt,
};
