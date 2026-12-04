use std::sync::{Arc, OnceLock, RwLock};

use bitwarden_api_base::new_http_client_builder;
use bitwarden_crypto::KeyStore;
use bitwarden_managed_settings_types::ManagementProfile;
use bitwarden_state::registry::StateRegistry;
use reqwest::header::{self, HeaderValue};

#[cfg(feature = "internal")]
use crate::key_management::{CryptoSettings, UnlockHandlers, state_bridge::StateBridge};
use crate::{
    auth::auth_tokens::{NoopTokenHandler, TokenHandler},
    client::{
        client::Client,
        client_settings::{ClientName, ClientSettings, HostPlatformInfo},
        internal::{ApiConfigurations, InternalClient},
    },
};

/// Builder for constructing [`Client`] instances with custom configuration.
pub struct ClientBuilder {
    settings: Option<ClientSettings>,
    token_handler: Arc<dyn TokenHandler>,
    state_registry: Option<StateRegistry>,
    middleware: Vec<Arc<dyn reqwest_middleware::Middleware>>,
    managed_profile: Option<Arc<RwLock<Option<ManagementProfile>>>>,
    #[cfg(not(target_arch = "wasm32"))]
    client_certificate: Option<Arc<super::ClientCertificate>>,
    #[cfg(not(target_arch = "wasm32"))]
    local_network_callback: Option<Arc<dyn super::LocalNetworkCallback>>,
    #[cfg(feature = "test-fixtures")]
    api_configurations: Option<Arc<ApiConfigurations>>,
}

impl ClientBuilder {
    /// Creates a new [`ClientBuilder`] with default settings.
    pub fn new() -> Self {
        Self {
            settings: None,
            token_handler: Arc::new(NoopTokenHandler),
            state_registry: None,
            middleware: Vec::new(),
            managed_profile: None,
            #[cfg(not(target_arch = "wasm32"))]
            client_certificate: None,
            #[cfg(not(target_arch = "wasm32"))]
            local_network_callback: None,
            #[cfg(feature = "test-fixtures")]
            api_configurations: None,
        }
    }

    /// Overrides the [`ApiConfigurations`] used by the client being built, allowing tests to inject
    /// a mocked [`bitwarden_api_api::apis::ApiClient`] via
    /// [`ApiConfigurations::from_api_client`]. Only available for testing.
    #[cfg(feature = "test-fixtures")]
    pub fn with_api_configurations(mut self, api_configurations: Arc<ApiConfigurations>) -> Self {
        self.api_configurations = Some(api_configurations);
        self
    }

    /// Presents `client_certificate` when the identity or API server requests client
    /// authentication (mTLS).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_client_certificate(
        mut self,
        client_certificate: Arc<super::ClientCertificate>,
    ) -> Self {
        self.client_certificate = Some(client_certificate);
        self
    }

    /// Awaits `callback` before the identity and API clients connect to a local-network address,
    /// and fails the request if it returns `false`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_local_network_callback(
        mut self,
        callback: Arc<dyn super::LocalNetworkCallback>,
    ) -> Self {
        // One wrapper for the identity and API clients, so they share the remembered allow.
        self.local_network_callback = Some(Arc::new(
            bitwarden_api_base::CachingLocalNetworkCallback::new(callback),
        ));
        self
    }

    /// Sets the [`ClientSettings`] for the client being built.
    pub fn with_settings(mut self, settings: ClientSettings) -> Self {
        self.settings = Some(settings);
        self
    }

    /// Sets a custom [`TokenHandler`] for managing authentication tokens.
    pub fn with_token_handler(mut self, token_handler: Arc<dyn TokenHandler>) -> Self {
        self.token_handler = token_handler;
        self
    }

    /// Sets additional middleware to be chained outermost (before auth middleware).
    pub fn with_middleware(
        mut self,
        middleware: Vec<Arc<dyn reqwest_middleware::Middleware>>,
    ) -> Self {
        self.middleware = middleware;
        self
    }

    /// Sets a custom [`StateRegistry`] for the client being built.
    /// If not set, defaults to [`StateRegistry::new_with_memory_db`].
    pub fn with_state(mut self, state_registry: StateRegistry) -> Self {
        self.state_registry = Some(state_registry);
        self
    }

    /// Low-level hook to store a managed-settings profile cell, shared with the host application
    /// that pushes profiles into it. Defaults to a fresh empty cell when not set.
    ///
    /// The `ManagedSettingsClient` in `bitwarden-managed-settings` supplies the cell. Instantiate
    /// the client through that crate instead of calling this directly.
    pub fn with_managed_profile(mut self, cell: Arc<RwLock<Option<ManagementProfile>>>) -> Self {
        self.managed_profile = Some(cell);
        self
    }

    /// Consumes the builder and constructs a [`Client`].
    pub fn build(self) -> Client {
        let settings = self.settings.unwrap_or_default();

        // Every HTTP client gets the transport settings, and only the identity and API clients
        // present the client certificate and check local-network access.
        #[cfg(not(target_arch = "wasm32"))]
        let (external_builder, bitwarden_builder) = (
            || {
                super::transport::apply_transport(
                    new_http_client_builder(),
                    settings.transport.as_ref(),
                )
            },
            || {
                let builder = match self.client_certificate.as_deref() {
                    Some(certificate) => {
                        bitwarden_api_base::new_http_client_builder_with_client_certificate(
                            certificate,
                        )
                    }
                    None => new_http_client_builder(),
                };
                let builder = match self.local_network_callback.clone() {
                    Some(callback) => builder
                        .dns_resolver(bitwarden_api_base::LocalNetworkResolver::new(callback)),
                    None => builder,
                };
                super::transport::apply_transport(builder, settings.transport.as_ref())
            },
        );
        #[cfg(target_arch = "wasm32")]
        let (external_builder, bitwarden_builder) =
            (new_http_client_builder, new_http_client_builder);

        let external_http_client = external_builder()
            .build()
            .expect("External HTTP Client build should not fail");

        let headers = build_default_headers(&HostPlatformInfo::from(&settings));

        let key_store = KeyStore::default();
        let state_registry = self
            .state_registry
            .unwrap_or_else(StateRegistry::new_with_memory_db);

        // Create the HTTP client for the Identity service, without authentication middleware.
        let identity_http_client = bitwarden_builder()
            .default_headers(headers.clone())
            .build()
            .expect("Bw HTTP Client build should not fail");
        // The resolver only sees hostnames, so IP-address hosts are checked by middleware.
        #[cfg(not(target_arch = "wasm32"))]
        let local_network_middleware = self.local_network_callback.clone().map(|callback| {
            Arc::new(bitwarden_api_base::LocalNetworkMiddleware::new(callback))
                as Arc<dyn reqwest_middleware::Middleware>
        });
        #[cfg(target_arch = "wasm32")]
        let local_network_middleware: Option<Arc<dyn reqwest_middleware::Middleware>> = None;

        let mut identity_middleware_builder =
            reqwest_middleware::ClientBuilder::new(identity_http_client);
        if let Some(mw) = &local_network_middleware {
            identity_middleware_builder = identity_middleware_builder.with_arc(mw.clone());
        }
        let identity = bitwarden_api_identity::Configuration {
            base_path: settings.identity_url,
            client: identity_middleware_builder.build(),
        };

        // Create the client for the API service, with authentication middleware.
        let auth_middleware = self.token_handler.initialize_middleware(
            &state_registry,
            identity.clone(),
            key_store.clone(),
        );

        // Build the API HTTP client conditionally: disable auto-redirect when additional
        // middleware is present so the outermost middleware can observe raw 3xx responses.
        // reqwest::redirect is not available on wasm32 targets; on WASM the middleware uses
        // a proactive cookie strategy instead of reactive 302/307 detection.
        #[cfg(not(target_arch = "wasm32"))]
        let api_http_client = if self.middleware.is_empty() {
            bitwarden_builder()
                .default_headers(headers)
                .build()
                .expect("Bw HTTP Client build should not fail")
        } else {
            bitwarden_builder()
                .default_headers(headers)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("Bw HTTP Client (no redirect) build should not fail")
        };

        #[cfg(target_arch = "wasm32")]
        let api_http_client = bitwarden_builder()
            .default_headers(headers)
            .build()
            .expect("Bw HTTP Client build should not fail");

        // Chain additional middleware outermost, then auth middleware innermost.
        let mut middleware_builder = reqwest_middleware::ClientBuilder::new(api_http_client);
        for mw in local_network_middleware.into_iter().chain(self.middleware) {
            middleware_builder = middleware_builder.with_arc(mw);
        }
        let bw_http_client = middleware_builder.with_arc(auth_middleware).build();
        let api = bitwarden_api_api::Configuration {
            base_path: settings.api_url,
            client: bw_http_client,
        };

        #[cfg(feature = "test-fixtures")]
        let api_configurations = self
            .api_configurations
            .unwrap_or_else(|| ApiConfigurations::new(identity, api, settings.device_type));
        #[cfg(not(feature = "test-fixtures"))]
        let api_configurations = ApiConfigurations::new(identity, api, settings.device_type);

        let managed_profile = self
            .managed_profile
            .unwrap_or_else(|| Arc::new(RwLock::new(None)));

        let client = Client {
            internal: Arc::new(InternalClient {
                user_id: OnceLock::new(),
                token_handler: self.token_handler,
                api_configurations,
                external_http_client,
                key_store,
                #[cfg(feature = "internal")]
                security_state: RwLock::new(None),
                #[cfg(feature = "internal")]
                state_bridge: StateBridge::new(),
                #[cfg(feature = "internal")]
                crypto_settings: CryptoSettings::new(),
                #[cfg(feature = "internal")]
                unlock_handlers: UnlockHandlers::default(),
                state_registry: Arc::new(state_registry),
                managed_profile,
            }),
        };

        // Configure the key store's cipher suite from the client's deployment, so all crypto
        // operations (e.g. the KDF for a new account) pick compliant algorithms.
        let cipher_suite = client.internal.deployment_type().cipher_suite();
        client
            .internal
            .get_key_store()
            .set_cipher_suite(cipher_suite);

        client
    }
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Build default headers for Bitwarden HttpClient
pub(crate) fn build_default_headers(info: &HostPlatformInfo) -> header::HeaderMap {
    let mut headers = header::HeaderMap::new();

    // Handle optional headers

    if let Some(device_identifier) = &info.device_identifier {
        headers.append(
            "Device-Identifier",
            HeaderValue::from_str(device_identifier)
                .expect("Device identifier should be a valid header value"),
        );
    }

    if let Some(client_type) = Into::<Option<ClientName>>::into(info.device_type) {
        headers.append(
            "Bitwarden-Client-Name",
            HeaderValue::from_str(&client_type.to_string())
                .expect("All ASCII strings are valid header values"),
        );
    }

    if let Some(version) = &info.bitwarden_client_version {
        headers.append(
            "Bitwarden-Client-Version",
            HeaderValue::from_str(version).expect("Version should be a valid header value"),
        );
    }

    if let Some(package_type) = &info.bitwarden_package_type {
        headers.append(
            "Bitwarden-Package-Type",
            HeaderValue::from_str(package_type)
                .expect("Package type should be a valid header value"),
        );
    }

    // Handle required headers

    headers.append(
        "Device-Type",
        HeaderValue::from_str(&(info.device_type as u8).to_string())
            .expect("All numbers are valid ASCII"),
    );

    headers.append(
        reqwest::header::USER_AGENT,
        HeaderValue::from_str(&info.user_agent).expect("User agent should be a valid header value"),
    );

    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_builder_default_builds() {
        let _client = ClientBuilder::new().build();
    }

    #[test]
    fn test_client_builder_with_settings_builds() {
        let settings = ClientSettings::default();
        let _client = ClientBuilder::new().with_settings(settings).build();
    }

    #[test]
    fn test_client_builder_with_token_handler_builds() {
        let handler: Arc<dyn TokenHandler> = Arc::new(NoopTokenHandler);
        let _client = ClientBuilder::new().with_token_handler(handler).build();
    }

    #[test]
    fn test_client_builder_chain_order_independence() {
        let _a = ClientBuilder::new()
            .with_settings(ClientSettings::default())
            .with_token_handler(Arc::new(NoopTokenHandler) as Arc<dyn TokenHandler>)
            .build();
        let _b = ClientBuilder::new()
            .with_token_handler(Arc::new(NoopTokenHandler) as Arc<dyn TokenHandler>)
            .with_settings(ClientSettings::default())
            .build();
    }

    #[test]
    fn test_client_builder_with_state_builds() {
        use bitwarden_state::registry::StateRegistry;
        let registry = StateRegistry::new_with_memory_db();
        let _client = ClientBuilder::new().with_state(registry).build();
    }

    #[test]
    fn test_client_builder_with_state_in_chain() {
        use bitwarden_state::registry::StateRegistry;
        let registry = StateRegistry::new_with_memory_db();
        let _client = ClientBuilder::new()
            .with_settings(ClientSettings::default())
            .with_state(registry)
            .build();
    }

    #[test]
    fn test_client_builder_defaults_to_an_empty_managed_profile() {
        let client = ClientBuilder::new().build();

        let handle = client.internal.managed_profile_handle();
        assert!(
            handle
                .read()
                .expect("cell should not be poisoned")
                .is_none()
        );
    }

    #[test]
    fn test_client_builder_with_managed_profile_shares_the_cell() {
        let cell = Arc::new(RwLock::new(Some(ManagementProfile::empty())));
        let client = ClientBuilder::new()
            .with_managed_profile(cell.clone())
            .build();

        *cell.write().expect("cell should not be poisoned") = None;

        let handle = client.internal.managed_profile_handle();
        assert!(
            handle
                .read()
                .expect("cell should not be poisoned")
                .is_none()
        );
    }

    #[test]
    fn test_client_builder_with_middleware_compiles() {
        struct StubMiddleware;

        #[async_trait::async_trait]
        impl reqwest_middleware::Middleware for StubMiddleware {
            async fn handle(
                &self,
                req: reqwest::Request,
                extensions: &mut http::Extensions,
                next: reqwest_middleware::Next<'_>,
            ) -> reqwest_middleware::Result<reqwest::Response> {
                next.run(req, extensions).await
            }
        }

        let arc_middleware: Arc<dyn reqwest_middleware::Middleware> = Arc::new(StubMiddleware);
        let _client = ClientBuilder::new()
            .with_middleware(vec![arc_middleware])
            .build();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_client_builder_local_network_callback_covers_identity_and_api() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Default)]
        struct DenyingCallback {
            calls: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl crate::LocalNetworkCallback for DenyingCallback {
            async fn on_local_network_request(
                &self,
                _host: String,
            ) -> Result<bool, crate::LocalNetworkCallbackError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(false)
            }
        }

        let callback = Arc::new(DenyingCallback::default());
        let client = ClientBuilder::new()
            .with_local_network_callback(callback.clone())
            .build();
        let configs = client.internal.get_api_configurations();

        // An IP-address host goes through the middleware, a hostname through the resolver.
        let identity = configs.identity_config.client.get("http://127.0.0.1:1/");
        assert!(identity.send().await.is_err());
        let api = configs.api_config.client.get("http://localhost:1/");
        assert!(api.send().await.is_err());

        assert_eq!(callback.calls.load(Ordering::SeqCst), 2);
    }
}
