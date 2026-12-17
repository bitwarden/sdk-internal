//! Bitwarden PAM access connector library, the core of the `bwac` binary.

bitwarden_commercial_marker::commercial_crate!();

// Links bitwarden-crypto's global `ZeroizingAllocator`, which wipes heap memory on free.
use bitwarden_crypto as _;

pub(crate) mod api;
pub(crate) mod auth;
/// CLI arguments.
pub mod cli;
/// Configuration loading.
pub mod config;
pub(crate) mod crypto;
/// Startup errors.
pub mod error;
/// Run loop configuration and exit reasons.
pub mod executor;
/// One process per access connector token on a host.
pub mod instance_lock;
pub(crate) mod integrations;
pub mod logging;
pub(crate) mod resolver;
pub(crate) mod sys;
#[cfg(test)]
mod test_support;

/// Run the connector poll loop until it exits; the result says why.
pub async fn run(
    cfg: executor::AccessConnectorConfig,
    cancel: bitwarden_threading::cancellation_token::CancellationToken,
) -> executor::RunExit {
    executor::run(cfg, cancel).await
}

/// Makes `ring` the process-wide rustls provider, which the MySQL client picks up through
/// `ClientConfig::builder()`. Without this, that call relies on exactly one provider being
/// compiled into the build and panics the moment a dependency adds a second. Safe to call more
/// than once.
pub fn install_default_crypto_provider() {
    // An error means a provider is already installed, which is all that is needed.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Serialises tests that mutate environment variables. Hold it for the whole mutation.
#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod provider_tests {
    #[test]
    fn the_default_provider_is_installed_explicitly_and_idempotently() {
        super::install_default_crypto_provider();
        super::install_default_crypto_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }
}
