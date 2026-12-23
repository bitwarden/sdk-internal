use std::{collections::HashMap, fmt};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::api::response::two_factor_providers::TwoFactorProviders;

#[derive(Serialize, Deserialize, PartialEq)]
pub(crate) struct IdentityTwoFactorResponse {
    pub error: String,
    pub error_description: String,
    #[serde(rename = "twoFactorProviders2", alias = "TwoFactorProviders2")]
    pub two_factor_providers: TwoFactorProviders,
    #[serde(rename = "captchaBypassToken", alias = "CaptchaBypassToken")]
    pub captcha_token: Option<String>,

    /// Stores unknown api response fields
    extra: Option<HashMap<String, Value>>,
}

impl fmt::Debug for IdentityTwoFactorResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The captcha bypass token and unknown extra fields are never printed.
        f.debug_struct("IdentityTwoFactorResponse")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn debug_does_not_leak_secrets() {
        let r = IdentityTwoFactorResponse {
            captcha_token: Some("SECRET-CAPTCHA".into()),
            extra: Some(HashMap::from([(
                "x".to_string(),
                serde_json::Value::from("SECRET-EXTRA"),
            )])),
            ..Default::default()
        };
        let d = format!("{r:?}");
        for n in ["SECRET-CAPTCHA", "SECRET-EXTRA"] {
            assert!(!d.contains(n), "Debug leaked {n}");
        }
    }

    impl Default for IdentityTwoFactorResponse {
        fn default() -> Self {
            Self {
                error: "invalid_grant".into(),
                error_description: "Two factor required.".into(),
                two_factor_providers: Default::default(),
                captcha_token: Default::default(),
                extra: Default::default(),
            }
        }
    }
}
