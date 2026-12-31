use std::sync::Arc;

use bitwarden_auth::token_management::PasswordManagerTokenHandler;
use bitwarden_core::{
    ClientBuilder,
    auth::{ClientManagedTokenHandler, ClientManagedTokens},
    client::tracing_middleware::ReqwestTracingMiddleware,
};
#[cfg(not(target_arch = "wasm32"))]
use bitwarden_core::{ClientCertificate, LocalNetworkCallback};
use bitwarden_managed_settings::ManagedSettingsClient;

use crate::PasswordManagerClient;

/// Builder for constructing [`PasswordManagerClient`] instances with custom configuration.
pub struct PasswordManagerClientBuilder {
    inner: ClientBuilder,
    cookie_provider:
        Option<std::sync::Arc<dyn bitwarden_server_communication_config::CookieProvider>>,
}

impl PasswordManagerClientBuilder {
    /// Creates a new [`PasswordManagerClientBuilder`] with default settings and SDK-managed
    /// tokens.
    pub fn new() -> Self {
        Self {
            inner: ClientBuilder::new()
                .with_token_handler(Arc::new(PasswordManagerTokenHandler::default())),
            cookie_provider: None,
        }
    }

    /// Sets the [`ClientSettings`](bitwarden_core::ClientSettings) for the client being built.
    pub fn with_settings(mut self, settings: bitwarden_core::ClientSettings) -> Self {
        self.inner = self.inner.with_settings(settings);
        self
    }

    /// Uses access tokens managed by the host application instead of SDK-managed tokens.
    pub fn with_client_managed_tokens(mut self, tokens: Arc<dyn ClientManagedTokens>) -> Self {
        self.inner = self
            .inner
            .with_token_handler(ClientManagedTokenHandler::new(tokens));
        self
    }

    /// Shares `managed_settings`' profile with the client being built.
    ///
    /// `managed_settings` is owned by the host application, which acquires a management profile
    /// from the operating system's device-management channel and pushes it in. Only its cell is
    /// captured, so profiles the host pushes later are visible to this client.
    pub fn with_managed_settings(mut self, managed_settings: &ManagedSettingsClient) -> Self {
        self.inner = self.inner.with_managed_profile(managed_settings.cell());
        self
    }

    /// Presents `client_certificate` when the identity or API server requests client
    /// authentication (mTLS).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_client_certificate(mut self, client_certificate: Arc<ClientCertificate>) -> Self {
        self.inner = self.inner.with_client_certificate(client_certificate);
        self
    }

    /// Awaits `callback` before the identity or API client connects to a local-network address,
    /// and fails the request if it returns `false`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_local_network_callback(mut self, callback: Arc<dyn LocalNetworkCallback>) -> Self {
        self.inner = self.inner.with_local_network_callback(callback);
        self
    }

    /// Sets an SSO load balancer cookie provider, enabling cookie middleware for
    /// self-hosted deployments behind sticky-session load balancers.
    pub fn with_server_communication_config(
        mut self,
        cookie_provider: std::sync::Arc<dyn bitwarden_server_communication_config::CookieProvider>,
    ) -> Self {
        self.cookie_provider = Some(cookie_provider);
        self
    }

    /// Consumes the builder and constructs a [`PasswordManagerClient`].
    pub fn build(self) -> PasswordManagerClient {
        let mut middleware: Vec<Arc<dyn reqwest_middleware::Middleware>> =
            vec![Arc::new(ReqwestTracingMiddleware)];

        if let Some(cookie_provider) = self.cookie_provider {
            middleware.push(Arc::new(
                bitwarden_server_communication_config::ServerCommunicationConfigMiddleware::new(
                    cookie_provider,
                ),
            ));
        }

        PasswordManagerClient(self.inner.with_middleware(middleware).build())
    }
}

impl Default for PasswordManagerClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pm_builder_default_builds() {
        let _client = PasswordManagerClientBuilder::new().build();
    }

    #[test]
    fn test_pm_builder_with_settings_builds() {
        let settings = bitwarden_core::ClientSettings::default();
        let _client = PasswordManagerClientBuilder::new()
            .with_settings(settings)
            .build();
    }

    #[test]
    fn test_pm_builder_with_managed_settings_shares_the_cell() {
        let managed_settings = ManagedSettingsClient::new();

        let client = PasswordManagerClientBuilder::new()
            .with_managed_settings(&managed_settings)
            .build();

        assert!(Arc::ptr_eq(
            &client.0.internal.managed_profile_handle(),
            &managed_settings.cell()
        ));
    }

    #[test]
    fn test_pm_builder_with_client_managed_tokens_builds() {
        #[derive(Debug)]
        struct MockTokens;

        #[async_trait::async_trait]
        impl ClientManagedTokens for MockTokens {
            async fn get_access_token(&self) -> Option<String> {
                None
            }
        }

        let _client = PasswordManagerClientBuilder::new()
            .with_client_managed_tokens(Arc::new(MockTokens))
            .build();
    }

    #[test]
    fn test_pm_builder_with_server_communication_config_builds() {
        struct MockCookieProvider;

        #[async_trait::async_trait]
        impl bitwarden_server_communication_config::CookieProvider for MockCookieProvider {
            async fn cookies(&self, _hostname: &str) -> Vec<(String, String)> {
                vec![]
            }

            async fn acquire_cookie(
                &self,
                _hostname: &str,
            ) -> Result<(), bitwarden_server_communication_config::AcquireCookieError> {
                Ok(())
            }

            async fn needs_bootstrap(&self, _hostname: &str) -> bool {
                false
            }
        }

        let _client = PasswordManagerClientBuilder::new()
            .with_server_communication_config(Arc::new(MockCookieProvider))
            .build();
    }
}
