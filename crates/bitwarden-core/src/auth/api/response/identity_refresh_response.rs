use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, PartialEq)]
#[cfg_attr(test, derive(Default))]
pub(crate) struct IdentityTokenRefreshResponse {
    pub access_token: String,
    pub expires_in: u64,
    pub refresh_token: Option<String>,
    token_type: String,
    scope: String,
}

impl fmt::Debug for IdentityTokenRefreshResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityTokenRefreshResponse")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_leak_secrets() {
        let r = IdentityTokenRefreshResponse {
            access_token: "SECRET-AT".into(),
            expires_in: 60,
            refresh_token: Some("SECRET-RT".into()),
            token_type: "Bearer".into(),
            scope: "api".into(),
        };
        let d = format!("{r:?}");
        for n in ["SECRET-AT", "SECRET-RT"] {
            assert!(!d.contains(n), "Debug leaked {n}");
        }
    }
}
