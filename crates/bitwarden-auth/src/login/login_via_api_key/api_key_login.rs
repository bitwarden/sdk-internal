use bitwarden_api_identity::apis::configuration::Configuration;

use crate::login::{
    LoginClient,
    api::{request::LoginApiRequest, send_login_request},
    login_via_api_key::{ApiKeyLoginApiRequest, ApiKeyLoginError, ApiKeyLoginRequest},
    models::LoginResponse,
};

#[bitwarden_ffi::wasm_export]
impl LoginClient {
    /// Authenticates a user with a personal API key.
    ///
    /// Returns the access token and the user decryption options. Unlocking the account is left to
    /// the caller.
    pub async fn login_via_api_key(
        &self,
        request: ApiKeyLoginRequest,
    ) -> Result<LoginResponse, ApiKeyLoginError> {
        let api_configs = self.client.internal.get_api_configurations();
        send_api_key_login_request(&api_configs.identity_config, &request).await
    }
}

/// Sends a personal API key login request to the Identity API.
pub(crate) async fn send_api_key_login_request(
    identity_config: &Configuration,
    request: &ApiKeyLoginRequest,
) -> Result<LoginResponse, ApiKeyLoginError> {
    let api_request: LoginApiRequest<ApiKeyLoginApiRequest> = request.into();
    send_login_request(identity_config, &api_request)
        .await
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use bitwarden_core::{Client, ClientSettings, DeviceType};
    use bitwarden_test::start_api_mock;
    use wiremock::{Mock, ResponseTemplate, matchers};

    use super::*;
    use crate::login::models::LoginDeviceRequest;

    const TEST_CLIENT_ID: &str = "user.060000fb-0922-4dd3-b170-6e15cb5df8c8";
    const TEST_CLIENT_SECRET: &str = "test-client-secret";
    const TEST_EMAIL: &str = "test@example.com";
    const TEST_ACCESS_TOKEN: &str = "test_access_token";
    const TEST_ENCRYPTED_USER_KEY: &str = "2.EvwbalCwa3ba6j/eEtGOLA==|Nd+7WgEZpd3fsGmpDHOknPhS9e8SVeXpmeJQDTLI3Ki9S7BB/L+k0TxzRnUtcMx646d4Nfco5mz7Q1mMrGO/PGtf4FNleyCR9LMIzHneiRI=|B9bEzJ4LLh0Vz2zexhBwZBQSmXWsPdRKL+haJG/KB6c=";

    fn make_login_client(mock_server: &wiremock::MockServer) -> LoginClient {
        LoginClient::new(Client::new(Some(ClientSettings {
            identity_url: format!("http://{}/identity", mock_server.address()),
            api_url: format!("http://{}/api", mock_server.address()),
            user_agent: "Bitwarden Rust-SDK [TEST]".into(),
            device_type: DeviceType::SDK,
            ..Default::default()
        })))
    }

    fn make_request() -> ApiKeyLoginRequest {
        ApiKeyLoginRequest {
            client_id: TEST_CLIENT_ID.to_string(),
            client_secret: TEST_CLIENT_SECRET.to_string(),
            device: LoginDeviceRequest {
                device_type: DeviceType::SDK,
                device_identifier: "test-device-id".to_string(),
                device_name: "Test Device".to_string(),
                device_push_token: None,
            },
        }
    }

    fn make_success_response() -> serde_json::Value {
        serde_json::json!({
            "access_token": TEST_ACCESS_TOKEN,
            "expires_in": 3600,
            "token_type": "Bearer",
            "scope": "api",
            "Key": TEST_ENCRYPTED_USER_KEY,
            "ForcePasswordReset": false,
            "Kdf": 0,
            "KdfIterations": 600000,
            "UserDecryptionOptions": {
                "HasMasterPassword": true,
                "MasterPasswordUnlock": {
                    "Kdf": { "KdfType": 0, "Iterations": 600000 },
                    "MasterKeyEncryptedUserKey": TEST_ENCRYPTED_USER_KEY,
                    "Salt": TEST_EMAIL
                },
                "Object": "userDecryptionOptions"
            }
        })
    }

    #[tokio::test]
    async fn sends_the_api_key_with_the_client_credentials_grant() {
        let mock = Mock::given(matchers::method("POST"))
            .and(matchers::path("identity/connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(make_success_response()))
            .expect(1);

        let (mock_server, _api_config) = start_api_mock(vec![mock]).await;
        let login_client = make_login_client(&mock_server);

        let LoginResponse::Authenticated(success) = login_client
            .login_via_api_key(make_request())
            .await
            .unwrap();

        let requests = mock_server.received_requests().await.unwrap();
        let body: std::collections::HashMap<String, String> =
            serde_urlencoded::from_bytes(&requests[0].body).unwrap();
        assert_eq!(body["grant_type"], "client_credentials");
        assert_eq!(body["scope"], "api");
        assert_eq!(body["client_id"], TEST_CLIENT_ID);
        assert_eq!(body["client_secret"], TEST_CLIENT_SECRET);
        assert_eq!(body["deviceType"], "SDK");
        assert_eq!(body["deviceIdentifier"], "test-device-id");
        assert_eq!(body["deviceName"], "Test Device");

        assert_eq!(success.access_token, TEST_ACCESS_TOKEN);
        assert_eq!(success.refresh_token, None);
        let unlock = success
            .user_decryption_options
            .master_password_unlock
            .expect("master password unlock data");
        assert_eq!(unlock.salt, TEST_EMAIL);
    }

    #[tokio::test]
    async fn invalid_client_is_an_invalid_api_key() {
        let mock = Mock::given(matchers::method("POST"))
            .and(matchers::path("identity/connect/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_client"
            })));

        let (mock_server, _api_config) = start_api_mock(vec![mock]).await;
        let login_client = make_login_client(&mock_server);

        let error = login_client
            .login_via_api_key(make_request())
            .await
            .unwrap_err();

        assert!(matches!(error, ApiKeyLoginError::InvalidApiKey));
    }

    #[tokio::test]
    async fn missing_user_decryption_options_is_unknown() {
        let mut response = make_success_response();
        response
            .as_object_mut()
            .expect("mock response is a JSON object")
            .remove("UserDecryptionOptions");
        let mock = Mock::given(matchers::method("POST"))
            .and(matchers::path("identity/connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(response));

        let (mock_server, _api_config) = start_api_mock(vec![mock]).await;
        let login_client = make_login_client(&mock_server);

        let error = login_client
            .login_via_api_key(make_request())
            .await
            .unwrap_err();

        assert!(matches!(error, ApiKeyLoginError::Unknown(_)));
    }
}
