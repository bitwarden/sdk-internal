use bitwarden_crypto::{EncString, KeyConnectorKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    Client,
    auth::{
        api::{
            request::ApiTokenRequest,
            response::{IdentityTokenResponse, IdentityTokenSuccessResponse},
        },
        login::{LoginError, PasswordLoginResponse, response::two_factor::TwoFactorProviders},
    },
    client::{LoginMethod, UserLoginMethod, encryption_settings::EncryptionSettingsError},
    key_management::{
        UserDecryptionData, account_cryptographic_state::WrappedAccountCryptographicState,
    },
    require,
};

pub(crate) async fn login_api_key(
    client: &Client,
    input: &ApiKeyLoginRequest,
) -> Result<ApiKeyLoginResponse, LoginError> {
    //info!("api key logging in");
    //debug!("{:#?}, {:#?}", client, input);

    let response = request_api_identity_tokens(client, input).await?;

    if let IdentityTokenResponse::Authenticated(r) = &response {
        client
            .internal
            .set_tokens(
                r.access_token.clone(),
                r.refresh_token.clone(),
                r.expires_in,
            )
            .await;

        let private_key: EncString = require!(&r.private_key).parse()?;

        let user_key_state = WrappedAccountCryptographicState::V1 { private_key };

        let master_password_unlock = r
            .user_decryption_options
            .as_ref()
            .map(UserDecryptionData::try_from)
            .transpose()?
            .and_then(|user_decryption| user_decryption.master_password_unlock);
        if let Some(master_password_unlock) = master_password_unlock {
            client
                .internal
                .initialize_user_crypto_master_password_unlock(
                    input.password.clone(),
                    master_password_unlock.clone(),
                    user_key_state,
                    &None,
                )?;

            client
                .internal
                .set_login_method(LoginMethod::User(UserLoginMethod::ApiKey {
                    client_id: input.client_id.clone(),
                    client_secret: input.client_secret.clone(),
                    email: master_password_unlock.salt,
                    kdf: master_password_unlock.kdf,
                }))
                .await;
        }
    }

    Ok(ApiKeyLoginResponse::process_response(response))
}

async fn request_api_identity_tokens(
    client: &Client,
    input: &ApiKeyLoginRequest,
) -> Result<IdentityTokenResponse, LoginError> {
    let config = client.internal.get_api_configurations();
    ApiTokenRequest::new(&input.client_id, &input.client_secret)
        .send(&config.identity_config)
        .await
}

pub(crate) async fn login_api_key_with_unlock(
    client: &Client,
    input: &ApiKeyUnlockLoginRequest,
) -> Result<ApiKeyLoginResponse, LoginError> {
    let config = client.internal.get_api_configurations();
    let response = ApiTokenRequest::new(&input.client_id, &input.client_secret)
        .send(&config.identity_config)
        .await?;

    if let IdentityTokenResponse::Authenticated(r) = &response {
        client
            .internal
            .set_tokens(
                r.access_token.clone(),
                r.refresh_token.clone(),
                r.expires_in,
            )
            .await;

        unlock_with_api_key_response(client, input, r).await?;
    }

    Ok(ApiKeyLoginResponse::process_response(response))
}

fn account_cryptographic_state(
    r: &IdentityTokenSuccessResponse,
) -> Result<WrappedAccountCryptographicState, LoginError> {
    match &r.account_keys {
        Some(account_keys) => WrappedAccountCryptographicState::try_from(account_keys)
            .map_err(|_| LoginError::InvalidResponse),
        None => Ok(WrappedAccountCryptographicState::V1 {
            private_key: require!(&r.private_key).parse()?,
        }),
    }
}

async fn unlock_with_api_key_response(
    client: &Client,
    input: &ApiKeyUnlockLoginRequest,
    r: &IdentityTokenSuccessResponse,
) -> Result<(), LoginError> {
    let account_crypto_state = account_cryptographic_state(r)?;
    let user_decryption = r
        .user_decryption_options
        .as_ref()
        .map(UserDecryptionData::try_from)
        .transpose()?;

    match &input.unlock {
        ApiKeyUnlock::MasterPassword { password } => {
            let master_password_unlock = user_decryption
                .and_then(|d| d.master_password_unlock)
                .ok_or(LoginError::UnlockMethodUnavailable(
                    "the account has no master password",
                ))?;
            client
                .internal
                .initialize_user_crypto_master_password_unlock(
                    password.clone(),
                    master_password_unlock.clone(),
                    account_crypto_state,
                    &None,
                )?;
            client
                .internal
                .set_login_method(LoginMethod::User(UserLoginMethod::ApiKey {
                    client_id: input.client_id.clone(),
                    client_secret: input.client_secret.clone(),
                    email: master_password_unlock.salt,
                    kdf: master_password_unlock.kdf,
                }))
                .await;
        }
        ApiKeyUnlock::KeyConnector { key_connector_url } => {
            let server_url = r
                .user_decryption_options
                .as_ref()
                .and_then(|o| o.key_connector_option.as_ref())
                .map(|o| o.key_connector_url.as_str());
            let url = resolve_key_connector_url(server_url, key_connector_url.as_deref())?;
            let wrapped_user_key: EncString = require!(&r.key).parse()?;
            let key_connector_key_response = client
                .internal
                .get_key_connector_client(url)
                .user_keys_api()
                .get_user_key()
                .await
                .map_err(|_| EncryptionSettingsError::KeyConnectorRetrievalFailed)?;
            let user_key = KeyConnectorKey::try_from(key_connector_key_response)?
                .decrypt_user_key(wrapped_user_key)?;
            client.internal.initialize_user_crypto_decrypted_key(
                user_key,
                account_crypto_state,
                &None,
            )?;
        }
    }

    Ok(())
}

/// Picks the Key Connector to request the user key from. The bearer access token is sent to it, so
/// the organization's URL from the server wins, and a caller URL that disagrees with it is
/// rejected rather than trusted. The caller URL is only used with servers that don't return the
/// option for API key logins.
fn resolve_key_connector_url(
    server_url: Option<&str>,
    caller_url: Option<&str>,
) -> Result<String, LoginError> {
    match (server_url, caller_url) {
        (Some(server), Some(caller))
            if server.trim_end_matches('/') != caller.trim_end_matches('/') =>
        {
            Err(LoginError::KeyConnectorUrlMismatch)
        }
        (Some(url), _) | (None, Some(url)) => Ok(url.to_string()),
        (None, None) => Err(LoginError::UnlockMethodUnavailable(
            "the server returned no Key Connector URL and none was provided",
        )),
    }
}

/// How to unlock the account after logging in with a personal API key.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ApiKeyUnlock {
    /// Unlock with the account master password.
    MasterPassword {
        /// Bitwarden account master password
        password: String,
    },
    /// Unlock with the user key held by the organization's Key Connector.
    KeyConnector {
        /// Expected Key Connector URL. The organization's URL returned by the server is used, and
        /// login fails if this differs from it. Only needed for servers that don't return the
        /// Key Connector option for API key logins.
        #[serde(default)]
        key_connector_url: Option<String>,
    },
}

/// Login to Bitwarden with a personal API key and unlock the account.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApiKeyUnlockLoginRequest {
    /// Bitwarden account client_id
    pub client_id: String,
    /// Bitwarden account client_secret
    pub client_secret: String,
    /// How to unlock the account
    pub unlock: ApiKeyUnlock,
}

impl std::fmt::Debug for ApiKeyUnlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiKeyUnlock::MasterPassword { .. } => {
                f.debug_struct("MasterPassword").finish_non_exhaustive()
            }
            ApiKeyUnlock::KeyConnector { key_connector_url } => f
                .debug_struct("KeyConnector")
                .field("key_connector_url", key_connector_url)
                .finish(),
        }
    }
}

impl std::fmt::Debug for ApiKeyUnlockLoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKeyUnlockLoginRequest")
            .field("client_id", &self.client_id)
            .field("unlock", &self.unlock)
            .finish_non_exhaustive()
    }
}

/// Login to Bitwarden with Api Key
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApiKeyLoginRequest {
    /// Bitwarden account client_id
    pub client_id: String,
    /// Bitwarden account client_secret
    pub client_secret: String,

    /// Bitwarden account master password
    pub password: String,
}

#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApiKeyLoginResponse {
    pub authenticated: bool,
    /// TODO: What does this do?
    pub reset_master_password: bool,
    /// Whether or not the user is required to update their master password
    pub force_password_reset: bool,
    two_factor: Option<TwoFactorProviders>,
}

impl ApiKeyLoginResponse {
    pub(crate) fn process_response(response: IdentityTokenResponse) -> ApiKeyLoginResponse {
        let password_response = PasswordLoginResponse::process_response(response);

        ApiKeyLoginResponse {
            authenticated: password_response.authenticated,
            reset_master_password: password_response.reset_master_password,
            force_password_reset: password_response.force_password_reset,
            two_factor: password_response.two_factor,
        }
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{
        KeyEncryptable, PrivateKey, PublicKeyEncryptionAlgorithm, SymmetricCryptoKey,
        SymmetricKeyAlgorithm,
    };
    use bitwarden_encoding::B64;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

    use super::*;
    use crate::{
        ClientSettings, DeviceType,
        auth::{TokenHandler, auth_tokens::NoopTokenHandler},
        key_management::SymmetricKeySlotId,
    };

    struct IgnoreTokensHandler;

    #[async_trait::async_trait]
    impl TokenHandler for IgnoreTokensHandler {
        fn initialize_middleware(
            &self,
            state_registry: &bitwarden_state::registry::StateRegistry,
            identity_config: bitwarden_api_base::Configuration,
            key_store: bitwarden_crypto::KeyStore<crate::key_management::KeySlotIds>,
        ) -> std::sync::Arc<dyn reqwest_middleware::Middleware> {
            NoopTokenHandler.initialize_middleware(state_registry, identity_config, key_store)
        }

        async fn set_tokens(&self, _: String, _: Option<String>, _: u64) {}
    }

    async fn client_with_identity_response(
        server: &MockServer,
        response: serde_json::Value,
    ) -> Client {
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .mount(server)
            .await;
        Client::new_with_token_handler(
            Some(ClientSettings {
                identity_url: format!("http://{}/identity", server.address()),
                api_url: format!("http://{}/api", server.address()),
                device_type: DeviceType::SDK,
                ..Default::default()
            }),
            std::sync::Arc::new(IgnoreTokensHandler),
        )
    }

    fn authenticated_response() -> serde_json::Value {
        serde_json::json!({
            "access_token": "token",
            "expires_in": 3600,
            "token_type": "Bearer",
            "Key": "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=",
            "PrivateKey": "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4=",
            "Kdf": 0,
            "KdfIterations": 600000,
            "ApiUseKeyConnector": true
        })
    }

    fn request(unlock: ApiKeyUnlock) -> ApiKeyUnlockLoginRequest {
        ApiKeyUnlockLoginRequest {
            client_id: "user.id".to_string(),
            client_secret: "secret".to_string(),
            unlock,
        }
    }

    #[tokio::test]
    async fn key_connector_without_url_is_rejected() {
        let server = MockServer::start().await;
        let client = client_with_identity_response(&server, authenticated_response()).await;

        let err = login_api_key_with_unlock(
            &client,
            &request(ApiKeyUnlock::KeyConnector {
                key_connector_url: None,
            }),
        )
        .await
        .unwrap_err();

        assert!(matches!(err, LoginError::UnlockMethodUnavailable(_)));
    }

    #[tokio::test]
    async fn master_password_without_unlock_data_is_rejected() {
        let server = MockServer::start().await;
        let client = client_with_identity_response(&server, authenticated_response()).await;

        let err = login_api_key_with_unlock(
            &client,
            &request(ApiKeyUnlock::MasterPassword {
                password: "asdfasdfasdf".to_string(),
            }),
        )
        .await
        .unwrap_err();

        assert!(matches!(err, LoginError::UnlockMethodUnavailable(_)));
    }

    struct UnlockableAccount {
        user_key: SymmetricCryptoKey,
        protected_private_key: String,
    }

    fn unlockable_account() -> UnlockableAccount {
        let user_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let protected_private_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1)
            .to_der()
            .unwrap()
            .encrypt_with_key(&user_key)
            .unwrap()
            .to_string();
        UnlockableAccount {
            user_key,
            protected_private_key,
        }
    }

    fn token_response(
        key: Option<String>,
        private_key: &str,
        user_decryption_options: serde_json::Value,
    ) -> serde_json::Value {
        serde_json::json!({
            "access_token": "token",
            "expires_in": 3600,
            "token_type": "Bearer",
            "Key": key,
            "PrivateKey": private_key,
            "Kdf": 0,
            "KdfIterations": 600000,
            "UserDecryptionOptions": user_decryption_options,
        })
    }

    /// Serves the user's Key Connector key at `/key-connector/user-keys` and returns the Key
    /// Connector URL and the user key wrapped by it.
    async fn mount_key_connector(
        server: &MockServer,
        user_key: &SymmetricCryptoKey,
        expected_calls: u64,
    ) -> (String, String) {
        let key_connector_key = KeyConnectorKey::make();
        let wrapped_user_key = key_connector_key
            .encrypt_user_key(user_key)
            .unwrap()
            .to_string();
        let key_connector_key: B64 = key_connector_key.into();
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/key-connector/user-keys"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "key": key_connector_key.to_string() })),
            )
            .expect(expected_calls)
            .mount(server)
            .await;
        (
            format!("http://{}/key-connector", server.address()),
            wrapped_user_key,
        )
    }

    fn assert_unlocked(client: &Client) {
        assert!(
            client
                .internal
                .get_key_store()
                .context()
                .has_symmetric_key(SymmetricKeySlotId::User)
        );
    }

    #[tokio::test]
    async fn key_connector_uses_server_key_connector_option() {
        let server = MockServer::start().await;
        let account = unlockable_account();
        let (url, wrapped_user_key) = mount_key_connector(&server, &account.user_key, 1).await;
        let response = token_response(
            Some(wrapped_user_key),
            &account.protected_private_key,
            serde_json::json!({
                "HasMasterPassword": false,
                "KeyConnectorOption": { "KeyConnectorUrl": url },
            }),
        );
        let client = client_with_identity_response(&server, response).await;

        login_api_key_with_unlock(
            &client,
            &request(ApiKeyUnlock::KeyConnector {
                key_connector_url: None,
            }),
        )
        .await
        .unwrap();

        assert_unlocked(&client);
    }

    #[tokio::test]
    async fn key_connector_accepts_matching_caller_url() {
        let server = MockServer::start().await;
        let account = unlockable_account();
        let (url, wrapped_user_key) = mount_key_connector(&server, &account.user_key, 1).await;
        let response = token_response(
            Some(wrapped_user_key),
            &account.protected_private_key,
            serde_json::json!({
                "HasMasterPassword": false,
                "KeyConnectorOption": { "KeyConnectorUrl": url },
            }),
        );
        let client = client_with_identity_response(&server, response).await;

        login_api_key_with_unlock(
            &client,
            &request(ApiKeyUnlock::KeyConnector {
                key_connector_url: Some(format!("{url}/")),
            }),
        )
        .await
        .unwrap();

        assert_unlocked(&client);
    }

    #[tokio::test]
    async fn key_connector_rejects_caller_url_that_differs_from_server() {
        let server = MockServer::start().await;
        let account = unlockable_account();
        let (url, wrapped_user_key) = mount_key_connector(&server, &account.user_key, 0).await;
        let response = token_response(
            Some(wrapped_user_key),
            &account.protected_private_key,
            serde_json::json!({
                "HasMasterPassword": false,
                "KeyConnectorOption": { "KeyConnectorUrl": url },
            }),
        );
        let client = client_with_identity_response(&server, response).await;

        let err = login_api_key_with_unlock(
            &client,
            &request(ApiKeyUnlock::KeyConnector {
                key_connector_url: Some("https://key-connector.attacker.example".to_string()),
            }),
        )
        .await
        .unwrap_err();

        assert!(matches!(err, LoginError::KeyConnectorUrlMismatch));
    }

    #[tokio::test]
    async fn key_connector_falls_back_to_caller_url_without_server_option() {
        let server = MockServer::start().await;
        let account = unlockable_account();
        let (url, wrapped_user_key) = mount_key_connector(&server, &account.user_key, 1).await;
        let response = token_response(
            Some(wrapped_user_key),
            &account.protected_private_key,
            serde_json::json!({ "HasMasterPassword": false }),
        );
        let client = client_with_identity_response(&server, response).await;

        login_api_key_with_unlock(
            &client,
            &request(ApiKeyUnlock::KeyConnector {
                key_connector_url: Some(url),
            }),
        )
        .await
        .unwrap();

        assert_unlocked(&client);
    }

    #[test]
    fn unlock_deserializes_without_key_connector_url() {
        let unlock: ApiKeyUnlock = serde_json::from_str(r#"{"keyConnector":{}}"#).unwrap();
        assert!(matches!(
            unlock,
            ApiKeyUnlock::KeyConnector {
                key_connector_url: None
            }
        ));
    }

    #[test]
    fn debug_redacts_secrets() {
        let mut input = request(ApiKeyUnlock::MasterPassword {
            password: "master-password-value".to_string(),
        });
        input.client_secret = "client-secret-value".to_string();
        let debug = format!("{input:?}");
        assert!(debug.contains(&input.client_id));
        assert!(!debug.contains("client-secret-value"));
        assert!(!debug.contains("master-password-value"));
    }

    #[test]
    fn unlock_fields_are_camel_case() {
        let unlock = ApiKeyUnlock::KeyConnector {
            key_connector_url: Some("https://kc.example.com".to_string()),
        };
        assert_eq!(
            serde_json::to_value(&unlock).unwrap(),
            serde_json::json!({ "keyConnector": { "keyConnectorUrl": "https://kc.example.com" } })
        );
    }
}
