//! Token handler implementation for Bitwarden Secrets Manager authentication.

use std::sync::{Arc, RwLock};

use bitwarden_core::{
    NotAuthenticatedError, OrganizationId,
    auth::{TokenHandler, login::LoginError},
    client::login_method::ServiceAccountLoginMethod,
    key_management::KeySlotIds,
};
use bitwarden_crypto::KeyStore;
use bitwarden_state::registry::StateRegistry;
use chrono::Utc;

use super::middleware::{MiddlewareExt, MiddlewareWrapper};
use crate::login::{
    login_via_api_key::{ApiKeyLoginRequest, send_api_key_login_request},
    models::LoginResponse,
};

/// Token handler for Bitwarden authentication.
#[derive(Clone, Default)]
pub struct SecretsManagerTokenHandler {
    inner: Arc<RwLock<SecretsManagerTokenHandlerInner>>,
}

#[derive(Clone, Default)]
struct SecretsManagerTokenHandlerInner {
    access_token: Option<String>,
    expires_on: Option<i64>,

    // Filled in by set_sm_login_method or set_user_api_key; the latest login wins.
    credential: Option<RenewalCredential>,
    identity_config: Option<bitwarden_api_api::Configuration>,
    key_store: Option<KeyStore<KeySlotIds>>,
}

/// What the handler logs in with again when the access token expires.
#[derive(Clone)]
enum RenewalCredential {
    /// A machine account access token.
    AccessToken(Arc<ServiceAccountLoginMethod>),
    /// A member's personal API key. Its grant issues no refresh token.
    UserApiKey(Arc<ApiKeyLoginRequest>),
}

#[async_trait::async_trait]
impl TokenHandler for SecretsManagerTokenHandler {
    fn initialize_middleware(
        &self,
        _state_registry: &StateRegistry,
        identity_config: bitwarden_api_api::Configuration,
        key_store: KeyStore<KeySlotIds>,
    ) -> Arc<dyn reqwest_middleware::Middleware> {
        {
            let mut inner = self.inner.write().expect("RwLock is not poisoned");
            inner.identity_config = Some(identity_config);
            inner.key_store = Some(key_store);
        }
        Arc::new(MiddlewareWrapper::new(self.clone()))
    }

    async fn set_tokens(
        &self,
        access_token: String,
        _refresh_token: Option<String>,
        expires_in: u64,
    ) {
        let mut inner = self.inner.write().expect("RwLock is not poisoned");
        inner.access_token = Some(access_token);
        inner.expires_on = Some(Utc::now().timestamp() + expires_in as i64);
    }

    async fn set_sm_login_method(&self, login_method: ServiceAccountLoginMethod) {
        let mut inner = self.inner.write().expect("RwLock is not poisoned");
        inner.credential = Some(RenewalCredential::AccessToken(Arc::new(login_method)));
    }
}

impl SecretsManagerTokenHandler {
    /// Renew tokens by logging in again with this personal API key, replacing any access token
    /// login method. The API key grant issues no refresh token.
    pub fn set_user_api_key(&self, request: ApiKeyLoginRequest) {
        let mut inner = self.inner.write().expect("RwLock is not poisoned");
        inner.credential = Some(RenewalCredential::UserApiKey(Arc::new(request)));
    }

    /// Get the organization ID associated with the current access token, if available.
    pub fn get_access_token_organization(&self) -> Option<OrganizationId> {
        let inner = self.inner.read().ok()?;
        let RenewalCredential::AccessToken(login_method) = inner.credential.as_ref()? else {
            return None;
        };
        match login_method.as_ref() {
            ServiceAccountLoginMethod::AccessToken {
                organization_id, ..
            } => Some(*organization_id),
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl MiddlewareExt for SecretsManagerTokenHandler {
    async fn current_token(&self) -> Option<(String, i64)> {
        let inner = self.inner.read().expect("RwLock is not poisoned").clone();
        Some((inner.access_token?, inner.expires_on?))
    }

    async fn renew_token(&mut self) -> Result<Option<String>, LoginError> {
        let inner = self.inner.read().expect("RwLock is not poisoned").clone();

        let identity_config = inner.identity_config.ok_or(NotAuthenticatedError)?;

        let (access_token, refresh_token, expires_in) =
            match inner.credential.ok_or(NotAuthenticatedError)? {
                RenewalCredential::AccessToken(login_method) => {
                    let key_store = inner.key_store.ok_or(NotAuthenticatedError)?;
                    bitwarden_core::auth::renew::renew_sm_token_sdk_managed(
                        login_method.as_ref(),
                        identity_config,
                        key_store,
                    )
                    .await?
                }
                RenewalCredential::UserApiKey(request) => {
                    let LoginResponse::Authenticated(success) =
                        send_api_key_login_request(&identity_config, &request)
                            .await
                            .map_err(|e| {
                                tracing::warn!("Renewing with the personal API key failed: {e}");
                                LoginError::AuthenticationFailed
                            })?;
                    (
                        success.access_token,
                        success.refresh_token,
                        success.expires_in,
                    )
                }
            };

        self.set_tokens(access_token.clone(), refresh_token, expires_in)
            .await;
        Ok(Some(access_token))
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bitwarden_api_api::apis::AuthRequired;
    use bitwarden_core::{auth::AccessToken, client::login_method::ServiceAccountLoginMethod};
    use bitwarden_state::registry::StateRegistry;
    use wiremock::MockServer;

    use super::*;
    use crate::token_management::test_utils::*;

    fn service_account_login_method() -> ServiceAccountLoginMethod {
        let access_token = AccessToken::from_str(
            "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ==",
        )
        .unwrap();

        ServiceAccountLoginMethod::AccessToken {
            access_token,
            organization_id: "00000000-0000-0000-0000-000000000001".parse().unwrap(),
            state_file: None,
        }
    }

    #[tokio::test]
    async fn attaches_existing_token_when_not_expired() {
        let app_server = start_app_server().await;
        let identity_server = MockServer::start().await;

        let handler = SecretsManagerTokenHandler::default();
        handler
            .set_sm_login_method(service_account_login_method())
            .await;
        handler
            .set_tokens("original-token".to_string(), None, 3600)
            .await;

        let registry = StateRegistry::new_with_memory_db();
        let client = build_client(&handler, &registry, &identity_server);

        let auth = send_auth_request(&client, &app_server).await;
        assert_eq!(auth.as_deref(), Some("Bearer original-token"));
        assert_eq!(identity_server.received_requests().await.unwrap().len(), 0);
        assert_eq!(app_server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn renews_expired_token() {
        let app_server = start_app_server().await;
        let identity_server = start_renewal_server("renewed-token").await;

        let handler = SecretsManagerTokenHandler::default();
        handler
            .set_sm_login_method(service_account_login_method())
            .await;
        // expires_in=0 puts the token inside the renewal margin.
        handler
            .set_tokens("expired-token".to_string(), None, 0)
            .await;

        let registry = StateRegistry::new_with_memory_db();
        let client = build_client(&handler, &registry, &identity_server);

        let auth = send_auth_request(&client, &app_server).await;
        assert_eq!(auth.as_deref(), Some("Bearer renewed-token"));
        assert_eq!(identity_server.received_requests().await.unwrap().len(), 1);
        assert_eq!(app_server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn retries_with_renewed_token_on_401() {
        let app_server = start_app_server_rejecting("stale-token").await;
        let identity_server = start_renewal_server("renewed-token").await;

        let handler = SecretsManagerTokenHandler::default();
        handler
            .set_sm_login_method(service_account_login_method())
            .await;
        // Locally-valid token forces renewal through the 401 retry path.
        handler
            .set_tokens("stale-token".to_string(), None, 3600)
            .await;

        let registry = StateRegistry::new_with_memory_db();
        let client = build_client(&handler, &registry, &identity_server);

        let response = client
            .get(format!("{}/test", app_server.uri()))
            .with_extension(AuthRequired::Bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);

        let requests = app_server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].headers.get("Authorization").unwrap(),
            "Bearer stale-token"
        );
        assert_eq!(
            requests[1].headers.get("Authorization").unwrap(),
            "Bearer renewed-token"
        );
        assert_eq!(identity_server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn refreshes_on_retry_when_initial_token_unavailable() {
        // First identity call fails, so the initial request goes out unauthenticated and the
        // forced renewal on retry produces a valid token.
        let app_server = start_app_server_accepting("renewed-token").await;
        let identity_server = start_renewal_server_failing_then_succeeding("renewed-token").await;

        let handler = SecretsManagerTokenHandler::default();
        handler
            .set_sm_login_method(service_account_login_method())
            .await;

        let registry = StateRegistry::new_with_memory_db();
        let client = build_client(&handler, &registry, &identity_server);

        let response = client
            .get(format!("{}/test", app_server.uri()))
            .with_extension(AuthRequired::Bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);

        let requests = app_server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].headers.get("Authorization").is_none());
        assert_eq!(
            requests[1].headers.get("Authorization").unwrap(),
            "Bearer renewed-token"
        );
        assert_eq!(identity_server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn concurrent_401s_trigger_a_single_renewal() {
        // Locally-valid tokens, so renewal only happens via the 401 retry path. Coalescing should
        // collapse the five retries into a single identity-server call.
        let app_server = start_app_server_rejecting("stale-token").await;
        let identity_server =
            start_renewal_server_with_delay("renewed-token", std::time::Duration::from_millis(100))
                .await;

        let handler = SecretsManagerTokenHandler::default();
        handler
            .set_sm_login_method(service_account_login_method())
            .await;
        handler
            .set_tokens("stale-token".to_string(), None, 3600)
            .await;

        let registry = StateRegistry::new_with_memory_db();
        let client = build_client(&handler, &registry, &identity_server);

        send_concurrent_auth_requests(&client, &app_server, 5).await;

        assert_eq!(identity_server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn concurrent_requests_trigger_a_single_renewal() {
        let app_server = start_app_server().await;
        // Renewal delay so that concurrent renewals would overlap if not serialized.
        let identity_server =
            start_renewal_server_with_delay("renewed-token", std::time::Duration::from_millis(100))
                .await;

        let handler = SecretsManagerTokenHandler::default();
        handler
            .set_sm_login_method(service_account_login_method())
            .await;
        handler
            .set_tokens("expired-token".to_string(), None, 0)
            .await;

        let registry = StateRegistry::new_with_memory_db();
        let client = build_client(&handler, &registry, &identity_server);

        send_concurrent_auth_requests(&client, &app_server, 5).await;

        assert_eq!(identity_server.received_requests().await.unwrap().len(), 1);
        let app_requests = app_server.received_requests().await.unwrap();
        assert_eq!(app_requests.len(), 5);
        for req in app_requests {
            assert_eq!(
                req.headers.get("Authorization").unwrap(),
                "Bearer renewed-token"
            );
        }
    }

    fn user_api_key_request() -> ApiKeyLoginRequest {
        ApiKeyLoginRequest {
            client_id: "user.client-id".to_string(),
            client_secret: "client-secret".to_string(),
            device: crate::login::models::LoginDeviceRequest {
                device_type: bitwarden_core::DeviceType::SDK,
                device_identifier: "device-id".to_string(),
                device_name: "Device".to_string(),
                device_push_token: None,
            },
        }
    }

    async fn start_user_api_key_identity_server(status: u16) -> MockServer {
        let server = MockServer::start().await;
        let response = if status == 200 {
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "renewed-token",
                "expires_in": 3600,
                "token_type": "Bearer",
                "scope": "api",
                "UserDecryptionOptions": { "HasMasterPassword": true }
            }))
        } else {
            wiremock::ResponseTemplate::new(status)
                .set_body_json(serde_json::json!({ "error": "invalid_client" }))
        };
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/connect/token"))
            .respond_with(response)
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn renews_with_user_api_key_when_no_access_token() {
        let app_server = start_app_server().await;
        let identity_server = start_user_api_key_identity_server(200).await;

        let handler = SecretsManagerTokenHandler::default();
        handler.set_user_api_key(user_api_key_request());
        handler
            .set_tokens("expired-token".to_string(), None, 0)
            .await;

        let registry = StateRegistry::new_with_memory_db();
        let client = build_client(&handler, &registry, &identity_server);

        let auth = send_auth_request(&client, &app_server).await;
        assert_eq!(auth.as_deref(), Some("Bearer renewed-token"));

        let requests = identity_server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let body = String::from_utf8(requests[0].body.clone()).unwrap();
        assert!(body.contains("grant_type=client_credentials"));
        assert!(body.contains("client_id=user.client-id"));
        assert!(body.contains("deviceIdentifier=device-id"));
    }

    #[tokio::test]
    async fn user_api_key_replaces_an_earlier_access_token_login() {
        let app_server = start_app_server().await;
        let identity_server = start_user_api_key_identity_server(200).await;

        let handler = SecretsManagerTokenHandler::default();
        handler
            .set_sm_login_method(service_account_login_method())
            .await;
        handler.set_user_api_key(user_api_key_request());
        handler
            .set_tokens("expired-token".to_string(), None, 0)
            .await;
        assert_eq!(handler.get_access_token_organization(), None);

        let registry = StateRegistry::new_with_memory_db();
        let client = build_client(&handler, &registry, &identity_server);

        let auth = send_auth_request(&client, &app_server).await;
        assert_eq!(auth.as_deref(), Some("Bearer renewed-token"));

        let requests = identity_server.received_requests().await.unwrap();
        let body = String::from_utf8(requests[0].body.clone()).unwrap();
        assert!(body.contains("client_id=user.client-id"));
    }

    #[tokio::test]
    async fn rejected_user_api_key_renewal_fails_authentication() {
        let identity_server = start_user_api_key_identity_server(400).await;

        let mut handler = SecretsManagerTokenHandler::default();
        handler.set_user_api_key(user_api_key_request());
        let registry = StateRegistry::new_with_memory_db();
        let _client = build_client(&handler, &registry, &identity_server);

        assert!(matches!(
            handler.renew_token().await,
            Err(LoginError::AuthenticationFailed)
        ));
    }
}
