#![doc = include_str!("../README.md")]

uniffi::setup_scaffolding!();

use std::sync::{Arc, Once};

use auth::AuthClient;
use bitwarden_core::{
    ClientCertificate, ClientSettings, LocalNetworkCallback, auth::ClientManagedTokens,
};

#[allow(missing_docs)]
pub mod auth;
#[allow(missing_docs)]
pub mod crypto;
/// Dev-only debug-capability tree, exposed to the mobile bindings. Compiled only
/// under the `debug-capabilities` feature; never ship in production.
#[cfg(feature = "debug-capabilities")]
pub mod debug;
#[allow(missing_docs)]
pub mod error;
mod log_callback;
#[allow(missing_docs)]
pub mod managed_settings;
#[allow(missing_docs)]
pub mod platform;
#[allow(missing_docs)]
pub mod policies;
#[allow(missing_docs)]
pub mod tools;
mod uniffi_support;
#[allow(missing_docs)]
pub mod vault;

#[cfg(target_os = "android")]
mod android_support;

use crypto::CryptoClient;
use error::{Error, Result};
pub use log_callback::LogCallback;
pub use managed_settings::ManagedSettingsBindingClient;
use platform::PlatformClient;
pub use platform::{
    AcquiredCookie, BootstrapConfig, ServerCommunicationConfig, ServerCommunicationConfigClient,
    ServerCommunicationConfigRepository, SsoCookieVendorConfig,
};
use tools::{ExporterClient, GeneratorClients, ImporterClient, SendClient, SshClient};
use vault::VaultClient;

#[allow(missing_docs)]
#[derive(uniffi::Object)]
pub struct Client(pub(crate) bitwarden_pm::PasswordManagerClient);

#[uniffi::export(async_runtime = "tokio")]
impl Client {
    /// Initialize a new instance of the SDK client
    ///
    /// `managed_settings` is the host-owned handle onto the operating system's Unified Endpoint
    /// Management profile. The client shares its profile, so profiles pushed after construction
    /// are visible here. Pass a fresh `ManagedSettingsBindingClient` where the host has no UEM
    /// source.
    ///
    /// `client_certificate` is presented when the Bitwarden server requests client authentication
    /// (mTLS).
    ///
    /// `local_network_callback` is awaited before the SDK connects to the Bitwarden server at a
    /// local-network address. Returning `false` fails the request at once instead of letting it
    /// time out.
    #[uniffi::constructor(default(client_certificate = None, local_network_callback = None))]
    pub fn new(
        token_provider: Arc<dyn ClientManagedTokens>,
        settings: Option<ClientSettings>,
        managed_settings: Arc<ManagedSettingsBindingClient>,
        client_certificate: Option<Arc<ClientCertificate>>,
        local_network_callback: Option<Arc<dyn LocalNetworkCallback>>,
    ) -> Self {
        init_logger(None, None, true);
        setup_error_converter();

        #[cfg(target_os = "android")]
        android_support::init();

        let mut builder = bitwarden_pm::PasswordManagerClient::builder()
            .with_client_managed_tokens(token_provider)
            .with_managed_settings(&managed_settings.0);
        if let Some(settings) = settings {
            builder = builder.with_settings(settings);
        }
        if let Some(certificate) = client_certificate {
            builder = builder.with_client_certificate(certificate);
        }
        if let Some(callback) = local_network_callback {
            builder = builder.with_local_network_callback(callback);
        }
        Self(builder.build())
    }

    /// Crypto operations
    pub fn crypto(&self) -> CryptoClient {
        CryptoClient(self.0.crypto())
    }

    /// Returns the key-management state bridge client used to register a
    /// host-supplied storage implementation.
    pub fn km_state_bridge(
        &self,
    ) -> bitwarden_core::key_management::state_bridge::StateBridgeClient {
        self.0.0.km_state_bridge()
    }

    /// Returns the user-crypto-management sub-client (PIN settings, key rotation, etc).
    pub fn user_crypto_management(
        &self,
    ) -> bitwarden_user_crypto_management::UserCryptoManagementClient {
        self.0.user_crypto_management()
    }

    /// Unlock related operations.
    pub fn unlock(&self) -> bitwarden_unlock::UnlockClient {
        self.0.unlock()
    }

    /// Key management operations that run on every sync.
    pub fn crypto_sync_handler(&self) -> bitwarden_crypto_sync_handler::CryptoSyncHandlerClient {
        self.0.crypto_sync_handler()
    }

    /// Vault item operations
    pub fn vault(&self) -> VaultClient {
        VaultClient(self.0.vault())
    }

    /// Collection related operations.
    ///
    /// This is registered directly on the top-level client in addition to being nested under
    /// [`vault`](Self::vault). Once mobile clients have migrated to this accessor, the nested one
    /// will be removed.
    pub fn collections(&self) -> vault::collections::CollectionsClient {
        vault::collections::CollectionsClient(self.0.collections())
    }

    #[allow(missing_docs)]
    pub fn platform(&self) -> PlatformClient {
        PlatformClient(self.0.0.clone())
    }

    /// Generator operations
    pub fn generators(&self) -> GeneratorClients {
        GeneratorClients(self.0.generator())
    }

    /// Exporters
    pub fn exporters(&self) -> ExporterClient {
        ExporterClient(self.0.exporters())
    }

    /// Importers
    pub fn importers(&self) -> ImporterClient {
        ImporterClient(self.0.importers())
    }

    /// Sends operations
    pub fn sends(&self) -> SendClient {
        SendClient(self.0.sends())
    }

    /// Send sync handler operations
    pub fn send_sync_handler(&self) -> bitwarden_send::SendSyncHandlerClient {
        self.0.send_sync_handler()
    }

    /// SSH operations
    pub fn ssh(&self) -> SshClient {
        SshClient()
    }

    /// Random-number generation operations
    pub fn random(&self) -> bitwarden_random::SdkRandomNumberClient {
        bitwarden_random::SdkRandomNumberClient::new()
    }

    /// Auth operations
    pub fn auth(&self) -> AuthClient {
        AuthClient(self.0.0.clone())
    }

    /// Whether the client is in Gov Mode.
    pub fn gov_mode(&self) -> bool {
        self.0.0.gov_mode()
    }

    /// Policy operations
    pub fn policies(&self) -> policies::PoliciesClient {
        use bitwarden_policies::PoliciesClientExt;
        policies::PoliciesClient(self.0.0.policies())
    }

    /// Test method, echoes back the input
    pub fn echo(&self, msg: String) -> String {
        msg
    }

    /// Test method, calls http endpoint
    pub async fn http_get(&self, url: String) -> Result<String> {
        let client = self.0.0.internal.get_http_client();
        let res = client
            .get(&url)
            .send()
            .await
            .map_err(|e| Error::Api(e.into()))?;

        res.text().await.map_err(|e| Error::Api(e.into()))
    }
}

#[cfg(feature = "debug-capabilities")]
#[uniffi::export]
impl Client {
    /// Dev-only debug capabilities that reach past the public API into internal
    /// state, for automated tooling. Available only when built with the
    /// `debug-capabilities` feature, which must never be enabled in production.
    pub fn debug(&self) -> debug::DebugClient {
        debug::DebugClient(self.0.debug())
    }
}

/// Checks settings a user entered before the app stores them, since the [`Client`] constructor
/// never fails and only logs invalid settings.
#[uniffi::export(default(client_certificate = None))]
pub fn validate_client_settings(
    settings: ClientSettings,
    client_certificate: Option<Arc<ClientCertificate>>,
) -> Result<()> {
    Ok(bitwarden_core::validate_client_settings(
        &settings,
        client_certificate.as_deref(),
    )?)
}

static INIT: Once = Once::new();

/// Log level for SDK logging
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LogLevel {
    /// Very detailed diagnostic information
    Trace,
    /// Diagnostic information for debugging
    Debug,
    /// Informational message
    Info,
    /// Potential problem that doesn't prevent the operation from completing
    Warn,
    /// Failure of an operation
    Error,
}

impl LogLevel {
    fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Trace => "trace",
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        }
    }
}

impl From<&tracing::Level> for LogLevel {
    fn from(level: &tracing::Level) -> Self {
        match *level {
            tracing::Level::TRACE => LogLevel::Trace,
            tracing::Level::DEBUG => LogLevel::Debug,
            tracing::Level::INFO => LogLevel::Info,
            tracing::Level::WARN => LogLevel::Warn,
            tracing::Level::ERROR => LogLevel::Error,
        }
    }
}

/// Initialize the SDK logger
///
/// This function should be called once before creating any SDK clients.
/// It initializes the tracing infrastructure for the SDK and optionally
/// registers a callback to receive log events.
///
/// # Parameters
/// - `callback`: Optional callback to receive SDK log events. Pass `None` to use only platform
///   loggers (oslog on iOS, logcat on Android).
/// - `level`: Optional minimum log level; events below it are dropped. Defaults to `Info` if not
///   specified. Can be overridden by the `RUST_LOG` environment variable at runtime or compile
///   time.
/// - `platform_logger`: Whether the SDK writes log events to the platform logger (oslog on iOS,
///   logcat on Android, stdout elsewhere). Defaults to `true`. Disable it when `callback` already
///   forwards events there, otherwise every event is logged twice.
///
/// # Example
/// ```kotlin
/// // Initialize with callback and trace-level logging before creating clients
/// initLogger(FlightRecorderCallback(), LogLevel.TRACE)
/// val client = Client(tokenProvider, settings, ManagedSettingsBindingClient())
/// ```
///
/// # Notes
/// - This function can only be called once - subsequent calls are ignored
/// - If not called explicitly, logging is auto-initialized when first client is created
#[uniffi::export(default(platform_logger = true))]
pub fn init_logger(
    callback: Option<Arc<dyn LogCallback>>,
    level: Option<LogLevel>,
    platform_logger: bool,
) {
    use tracing_subscriber::{EnvFilter, layer::SubscriberExt as _, util::SubscriberInitExt as _};

    INIT.call_once(|| {
        // the log level prioritization is determined by:
        //    1. if RUST_LOG is detected at runtime
        //    2. if RUST_LOG is provided at compile time
        //    3. the level parameter passed by the caller
        //    4. default to INFO
        let level = level.as_ref().map(|l| l.as_str()).unwrap_or("info");
        let filter = EnvFilter::builder()
            .with_default_directive(
                option_env!("RUST_LOG")
                    .unwrap_or(level)
                    .parse()
                    .expect("should provide valid log level at compile time."),
            )
            .from_env_lossy();

        // `Option<L>` is a `Layer`, so disabled sinks are attached as `None`
        let fmtlayer = platform_logger.then(|| {
            tracing_subscriber::fmt::layer()
                .with_ansi(true)
                .with_file(true)
                .with_line_number(true)
                .with_target(true)
                .pretty()
        });

        // Build base registry once instead of duplicating per-platform
        let registry = tracing_subscriber::registry().with(fmtlayer).with(filter);

        // Conditionally add callback layer if provided
        // Use Option to avoid type incompatibility between Some/None branches
        let callback_layer = callback.map(log_callback::CallbackLayer::new);
        let registry = registry.with(callback_layer);
        #[cfg(target_os = "ios")]
        {
            const TAG: &str = "com.8bit.bitwarden";
            registry
                .with(platform_logger.then(|| tracing_oslog::OsLogger::new(TAG, "default")))
                .init();
        }

        #[cfg(target_os = "android")]
        {
            const TAG: &str = "com.bitwarden.sdk";
            registry
                .with(platform_logger.then(|| {
                    tracing_android::layer(TAG)
                        .expect("initialization of android logcat tracing layer")
                }))
                .init();
        }

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            registry.init();
        }
        #[cfg(feature = "dangerous-crypto-debug")]
        tracing::warn!(
            "Dangerous crypto debug features are enabled. THIS MUST NOT BE USED IN PRODUCTION BUILDS!!"
        );
    });
}

/// Setup the error converter to ensure conversion errors don't cause panics
/// Check [`bitwarden_uniffi_error`] for more details
fn setup_error_converter() {
    bitwarden_uniffi_error::set_error_to_uniffi_error(|e| {
        crate::error::BitwardenError::Conversion(e.to_string()).into()
    });
}
#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    // Mock token provider for testing
    #[derive(Debug)]
    struct MockTokenProvider;

    #[async_trait::async_trait]
    impl ClientManagedTokens for MockTokenProvider {
        async fn get_access_token(&self) -> Option<String> {
            Some("mock_token".to_string())
        }
    }
    /// Mock LogCallback implementation for testing
    struct TestLogCallback {
        logs: Arc<Mutex<Vec<(LogLevel, String, String)>>>,
    }
    impl LogCallback for TestLogCallback {
        fn on_log(&self, level: LogLevel, target: String, message: String) -> Result<()> {
            self.logs
                .lock()
                .expect("Failed to lock logs mutex")
                .push((level, target, message));
            Ok(())
        }
    }

    // Log callback unit tests only test happy path because running this with
    // Once means we get one registered callback per test run. There are
    // other tests written as integration tests in the /tests/ folder that
    // assert more specific details.
    #[test]
    fn test_callback_receives_logs() {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let callback = Arc::new(TestLogCallback { logs: logs.clone() });

        // Initialize logger with callback before creating client
        init_logger(Some(callback), None, true);

        // Create client
        let _client = Client::new(
            Arc::new(MockTokenProvider),
            None,
            Arc::new(ManagedSettingsBindingClient::new()),
            None,
            None,
        );

        // Trigger a log
        tracing::info!("test message from SDK");

        // Verify callback received it
        let captured = logs.lock().expect("Failed to lock logs mutex");
        assert!(!captured.is_empty(), "Callback should receive logs");

        // Find our specific test log (there may be other SDK logs during init)
        let test_log = captured
            .iter()
            .find(|(_, _, msg)| msg.contains("test message"))
            .expect("Should find our test log message");

        assert_eq!(test_log.0, LogLevel::Info);
        assert!(test_log.2.contains("test message"));
    }
}
