use bitwarden_pm::PasswordManagerClient;

use crate::vault::VaultClient;

/// A Password Manager session: one account, its authentication and its keys.
#[derive(Clone)]
pub struct Client {
    internal: PasswordManagerClient,
}

impl Client {
    /// Wraps an internal client, sharing its session.
    ///
    /// Not covered by semver; see the [crate documentation](crate#the-unstable-feature).
    #[cfg(feature = "unstable")]
    pub fn from_unstable(internal: PasswordManagerClient) -> Self {
        Self { internal }
    }

    /// Vault operations.
    pub fn vault(&self) -> VaultClient {
        VaultClient::from_internal(self.internal.vault())
    }

    /// Returns the internal client of this session, for calling internal APIs that have no stable
    /// equivalent yet. It shares authentication and keys with this [`Client`].
    ///
    /// Not covered by semver; see the [crate documentation](crate#the-unstable-feature).
    #[cfg(feature = "unstable")]
    pub fn unstable(&self) -> &PasswordManagerClient {
        &self.internal
    }
}
