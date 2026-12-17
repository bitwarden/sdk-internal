use bitwarden_crypto::UnsignedSharedKey;
use bitwarden_organizations::OrganizationUserId;
use serde::{Deserialize, Serialize};

/// The organization key, encapsulated to one member's public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record]
pub struct MemberKey {
    /// The organization membership the key is for.
    pub organization_user_id: OrganizationUserId,
    /// The organization key, encapsulated to the member's public key.
    pub key: UnsignedSharedKey,
}
