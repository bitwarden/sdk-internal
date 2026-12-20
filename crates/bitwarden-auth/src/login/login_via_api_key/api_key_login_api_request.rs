use serde::{Deserialize, Serialize};

use crate::{
    api::enums::{GrantType, Scope, scopes_to_string},
    login::{api::request::LoginApiRequest, login_via_api_key::ApiKeyLoginRequest},
};

/// Internal API request model for logging in with a personal API key.
///
/// The API key's `client_id` is sent as the request's OAuth2 `client_id`, and the secret as
/// `client_secret`. Both are combined with the common login fields in [`LoginApiRequest`].
#[derive(Serialize, Deserialize)]
pub(crate) struct ApiKeyLoginApiRequest {
    pub client_secret: String,
}

impl std::fmt::Debug for ApiKeyLoginApiRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKeyLoginApiRequest")
            .finish_non_exhaustive()
    }
}

/// Personal API keys are only granted the `api` scope.
impl From<&ApiKeyLoginRequest> for LoginApiRequest<ApiKeyLoginApiRequest> {
    fn from(request: &ApiKeyLoginRequest) -> Self {
        let mut api_request = LoginApiRequest::new(
            request.client_id.clone(),
            GrantType::ClientCredentials,
            request.device.device_type,
            request.device.device_identifier.clone(),
            request.device.device_name.clone(),
            request.device.device_push_token.clone(),
            ApiKeyLoginApiRequest {
                client_secret: request.client_secret.clone(),
            },
        );
        api_request.scope = scopes_to_string(&[Scope::Api]);
        api_request
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::DeviceType;

    use super::*;
    use crate::login::models::LoginDeviceRequest;

    fn request() -> ApiKeyLoginRequest {
        ApiKeyLoginRequest {
            client_id: "user.client-id".to_string(),
            client_secret: "client-secret".to_string(),
            device: LoginDeviceRequest {
                device_type: DeviceType::SDK,
                device_identifier: "device-id".to_string(),
                device_name: "Device".to_string(),
                device_push_token: None,
            },
        }
    }

    #[test]
    fn uses_the_client_credentials_grant_and_api_scope() {
        let api_request: LoginApiRequest<ApiKeyLoginApiRequest> = (&request()).into();

        assert_eq!(api_request.grant_type, GrantType::ClientCredentials);
        assert_eq!(api_request.scope, "api");
        assert_eq!(api_request.client_id, "user.client-id");
        assert_eq!(
            api_request.login_mechanism_fields.client_secret,
            "client-secret"
        );
        assert_eq!(api_request.device_type, DeviceType::SDK);
        assert_eq!(api_request.device_identifier, "device-id");
    }

    #[test]
    fn debug_omits_the_client_secret() {
        let api_request: LoginApiRequest<ApiKeyLoginApiRequest> = (&request()).into();

        assert!(!format!("{api_request:?}").contains("client-secret"));
    }
}
