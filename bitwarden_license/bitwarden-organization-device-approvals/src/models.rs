use bitwarden_core::UserId;
use bitwarden_organizations::OrganizationUserId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::AuthRequestId;

/// A pending admin device request awaiting approval by an organization admin.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[bitwarden_ffi::wasm_record]
#[serde(rename_all = "camelCase")]
pub struct PendingAdminDeviceRequest {
    pub id: AuthRequestId,
    pub user_id: UserId,
    pub organization_user_id: OrganizationUserId,
    pub email: String,
    pub request_device_identifier: String,
    pub request_device_type: String,
    pub request_ip_address: String,
    pub creation_date: DateTime<Utc>,
    /// The device fingerprint phrase to show the admin.
    pub device_fingerprint: String,
}
