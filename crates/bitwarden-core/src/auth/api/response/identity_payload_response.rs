use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, PartialEq)]
#[cfg_attr(test, derive(Default))]
pub(crate) struct IdentityTokenPayloadResponse {
    pub access_token: String,
    pub expires_in: u64,
    pub refresh_token: Option<String>,
    token_type: String,
    scope: String,

    pub(crate) encrypted_payload: String,
}

impl fmt::Debug for IdentityTokenPayloadResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityTokenPayloadResponse")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_leak_secrets() {
        let r = IdentityTokenPayloadResponse {
            access_token: "SECRET-AT".into(),
            expires_in: 3600,
            refresh_token: Some("SECRET-RT".into()),
            token_type: "Bearer".into(),
            scope: "api.secrets".into(),
            encrypted_payload: "SECRET-PAYLOAD".into(),
        };
        let d = format!("{r:?}");
        for n in ["SECRET-AT", "SECRET-RT", "SECRET-PAYLOAD"] {
            assert!(!d.contains(n));
        }
    }
}
