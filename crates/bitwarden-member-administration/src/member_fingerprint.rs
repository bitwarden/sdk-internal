use bitwarden_crypto_identity::Fingerprint;
use bitwarden_organizations::OrganizationUserId;
use serde::{Deserialize, Serialize};

/// The fingerprint of one organization member's public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record]
pub struct MemberFingerprint {
    /// The organization membership the fingerprint belongs to.
    pub organization_user_id: OrganizationUserId,
    /// The fingerprint of the member's user public key.
    pub fingerprint: Fingerprint,
}
