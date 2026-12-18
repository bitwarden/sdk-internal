use std::{collections::HashMap, fmt, num::NonZeroU32};

use bitwarden_api_identity::models::KdfType;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::api::response::user_decryption_options_response::UserDecryptionOptionsResponseModel;

#[derive(Serialize, Deserialize, PartialEq)]
pub(crate) struct IdentityTokenSuccessResponse {
    pub access_token: String,
    pub expires_in: u64,
    pub refresh_token: Option<String>,
    token_type: String,

    #[serde(rename = "privateKey", alias = "PrivateKey")]
    pub(crate) private_key: Option<String>,
    #[serde(alias = "Key")]
    pub(crate) key: Option<String>,
    #[serde(rename = "twoFactorToken")]
    two_factor_token: Option<String>,
    #[serde(alias = "Kdf")]
    kdf: KdfType,
    #[serde(rename = "kdfIterations", alias = "KdfIterations")]
    kdf_iterations: NonZeroU32,

    // Defaulted for forward compatibility: newer servers omit these top-level flags, having moved
    // the data into `userDecryptionOptions` / `masterPasswordPolicy`. A missing field would
    // otherwise fail success-response parsing and degrade the login into a refresh response.
    #[serde(default, rename = "resetMasterPassword", alias = "ResetMasterPassword")]
    pub reset_master_password: bool,
    #[serde(default, rename = "forcePasswordReset", alias = "ForcePasswordReset")]
    pub force_password_reset: bool,
    #[serde(rename = "apiUseKeyConnector", alias = "ApiUseKeyConnector")]
    api_use_key_connector: Option<bool>,
    #[serde(rename = "keyConnectorUrl", alias = "KeyConnectorUrl")]
    key_connector_url: Option<String>,

    #[serde(rename = "userDecryptionOptions", alias = "UserDecryptionOptions")]
    pub(crate) user_decryption_options: Option<UserDecryptionOptionsResponseModel>,

    /// Stores unknown api response fields
    extra: Option<HashMap<String, Value>>,
}

impl fmt::Debug for IdentityTokenSuccessResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Tokens, keys and unknown extra fields are never printed.
        f.debug_struct("IdentityTokenSuccessResponse")
            .field("expires_in", &self.expires_in)
            .field("kdf", &self.kdf)
            .field("kdf_iterations", &self.kdf_iterations)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod test {
    use bitwarden_crypto::Kdf;

    use super::*;

    #[test]
    fn debug_does_not_leak_secrets() {
        let r = IdentityTokenSuccessResponse {
            access_token: "SECRET-AT".into(),
            refresh_token: Some("SECRET-RT".into()),
            private_key: Some("SECRET-PK".into()),
            key: Some("SECRET-KEY".into()),
            two_factor_token: Some("SECRET-2FA".into()),
            key_connector_url: Some("https://SECRET-KC".into()),
            extra: Some(HashMap::from([(
                "x".to_string(),
                Value::from("SECRET-EXTRA"),
            )])),
            ..Default::default()
        };
        let d = format!("{r:?}");
        for n in [
            "SECRET-AT",
            "SECRET-RT",
            "SECRET-PK",
            "SECRET-KEY",
            "SECRET-2FA",
            "SECRET-KC",
            "SECRET-EXTRA",
        ] {
            assert!(!d.contains(n), "Debug leaked {n}");
        }
    }

    impl Default for IdentityTokenSuccessResponse {
        fn default() -> Self {
            let Kdf::PBKDF2 { iterations } = Kdf::default_pbkdf2() else {
                panic!("Expected default KDF to be PBKDF2");
            };

            Self {
                access_token: Default::default(),
                expires_in: Default::default(),
                refresh_token: Default::default(),
                token_type: Default::default(),
                private_key: Default::default(),
                key: Default::default(),
                two_factor_token: Default::default(),
                kdf: KdfType::PBKDF2_SHA256,
                kdf_iterations: iterations,
                reset_master_password: Default::default(),
                force_password_reset: Default::default(),
                api_use_key_connector: Default::default(),
                key_connector_url: Default::default(),
                user_decryption_options: Default::default(),
                extra: Default::default(),
            }
        }
    }
}
