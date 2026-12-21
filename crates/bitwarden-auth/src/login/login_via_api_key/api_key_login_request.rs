use serde::{Deserialize, Serialize};

use crate::login::models::LoginDeviceRequest;

/// Public SDK request model for logging in with a personal API key.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))] // add mobile support
#[bitwarden_ffi::wasm_record] // add wasm support
pub struct ApiKeyLoginRequest {
    /// Personal API key client ID, in the form `user.<user id>`.
    pub client_id: String,
    /// Personal API key client secret.
    pub client_secret: String,
    /// The device making the request.
    pub device: LoginDeviceRequest,
}

impl std::fmt::Debug for ApiKeyLoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKeyLoginRequest")
            .field("client_id", &self.client_id)
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::DeviceType;

    use super::*;

    #[test]
    fn debug_omits_the_client_secret() {
        let request = ApiKeyLoginRequest {
            client_id: "user.client-id".to_string(),
            client_secret: "super-secret".to_string(),
            device: LoginDeviceRequest {
                device_type: DeviceType::SDK,
                device_identifier: "device-id".to_string(),
                device_name: "Device".to_string(),
                device_push_token: None,
            },
        };

        let debug = format!("{request:?}");

        assert!(debug.contains("user.client-id"));
        assert!(!debug.contains("super-secret"));
    }
}
