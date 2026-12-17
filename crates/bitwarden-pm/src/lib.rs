#![doc = include_str!("../README.md")]

#[cfg(feature = "bitwarden-license")]
mod commercial;

/// Dev-only debug-capability tree rooted on the top-level client. Compiled only
/// under the `debug-capabilities` feature.
#[cfg(feature = "debug-capabilities")]
pub mod debug;

use std::sync::Arc;

use bitwarden_auth::AuthClientExt as _;
#[cfg(not(target_arch = "wasm32"))]
use bitwarden_core::ClientCertificate;
use bitwarden_core::{
    ClientBuilder, FromClient,
    auth::{ClientManagedTokenHandler, ClientManagedTokens},
    client::tracing_middleware::ReqwestTracingMiddleware,
};
use bitwarden_crypto_cipher_suite::CryptoCipherSuiteClientExt as _;
use bitwarden_crypto_identity::CryptoIdentityClientExt as _;
#[cfg(not(target_arch = "wasm32"))]
use bitwarden_crypto_sync_handler::CryptoSyncHandler;
use bitwarden_crypto_sync_handler::CryptoSyncHandlerClientExt as _;
use bitwarden_emergency_access::EmergencyAccessClientExt as _;
#[cfg(feature = "wasm")]
use bitwarden_encrypted_migrator::EncryptedMigratorClientExt as _;
use bitwarden_exporters::ExporterClientExt as _;
use bitwarden_generators::GeneratorClientsExt as _;
use bitwarden_importers::ImporterClientExt as _;
use bitwarden_managed_settings::{ManagedSettingsClient, ManagedSettingsClientExt as _};
use bitwarden_member_administration::OrganizationUsersManagementClientExt as _;
use bitwarden_organization_account_recovery::{
    AccountRecoveryAdministratorClientExt as _, AccountRecoveryMemberClientExt as _,
};
use bitwarden_organization_crypto_management::OrganizationCryptoManagementClientExt as _;
use bitwarden_organization_domains::OrganizationDomainsClientExt as _;
use bitwarden_organization_invite_link::InviteLinkClientExt as _;
use bitwarden_organizations::OrganizationsClientExt as _;
use bitwarden_policies::{PoliciesClientExt as _, PolicySyncHandler};
use bitwarden_send::{SendClientExt as _, SendSyncHandler, SendSyncHandlerClientExt as _};
use bitwarden_sync::SyncClientExt as _;
use bitwarden_unlock::UnlockClientExt as _;
use bitwarden_user_crypto_management::UserCryptoManagementClientExt;
use bitwarden_vault::{FolderSyncHandler, VaultClientExt as _};

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

/// Re-export subclients for easier access
pub mod clients {
    pub use bitwarden_auth::AuthClient;
    pub use bitwarden_collections::collection_client::CollectionsClient;
    pub use bitwarden_core::key_management::CryptoClient;
    pub use bitwarden_crypto_cipher_suite::CryptoCipherSuiteClient;
    pub use bitwarden_crypto_identity::CryptoIdentityClient;
    pub use bitwarden_crypto_sync_handler::CryptoSyncHandlerClient;
    pub use bitwarden_emergency_access::EmergencyAccessClient;
    pub use bitwarden_exporters::ExporterClient;
    pub use bitwarden_generators::GeneratorClient;
    pub use bitwarden_importers::ImporterClient;
    pub use bitwarden_member_administration::OrganizationUsersManagementClient;
    pub use bitwarden_organization_account_recovery::{
        AccountRecoveryAdministratorClient, AccountRecoveryMemberClient,
    };
    pub use bitwarden_organization_crypto_management::OrganizationCryptoManagementClient;
    pub use bitwarden_organization_domains::OrganizationDomainsClient;
    pub use bitwarden_organization_invite_link::InviteLinkClient;
    pub use bitwarden_organizations::OrganizationsClient;
    pub use bitwarden_policies::PolicyClient;
    pub use bitwarden_send::{SendClient, SendSyncHandlerClient};
    pub use bitwarden_sync::SyncClient;
    pub use bitwarden_unlock::UnlockClient;
    pub use bitwarden_vault::VaultClient;
}
#[cfg(feature = "bitwarden-license")]
pub use commercial::CommercialPasswordManagerClient;

mod builder;
pub mod migrations;
pub use bitwarden_core::{RehydrationError, SaveStateData};
pub use bitwarden_unlock::{SessionKey, UnlockError, UnlockMethod};
pub use builder::PasswordManagerClientBuilder;

/// The main entry point for the Bitwarden Password Manager SDK
#[derive(Clone)]
pub struct PasswordManagerClient(pub bitwarden_core::Client);

impl PasswordManagerClient {
    /// Initialize a new instance of the SDK client
    pub fn new(settings: Option<bitwarden_core::ClientSettings>) -> Self {
        let mut builder = PasswordManagerClientBuilder::new();
        if let Some(s) = settings {
            builder = builder.with_settings(s);
        }
        builder.build()
    }

    /// Returns a [`PasswordManagerClientBuilder`] for constructing a new [`PasswordManagerClient`].
    pub fn builder() -> PasswordManagerClientBuilder {
        PasswordManagerClientBuilder::new()
    }

    /// Initialize a new instance of the SDK client with client-managed tokens and a shared
    /// managed-settings handle.
    ///
    /// `managed_settings` is owned by the host application, which acquires a management profile
    /// from the operating system's device-management channel and pushes it in. Only its cell is
    /// captured, so profiles the host pushes later are visible to this client.
    pub fn new_with_client_tokens(
        settings: Option<bitwarden_core::ClientSettings>,
        tokens: Arc<dyn ClientManagedTokens>,
        managed_settings: &ManagedSettingsClient,
    ) -> Self {
        let client = Self::client_tokens_builder(settings, tokens, managed_settings).build();
        #[cfg(feature = "wasm")]
        bitwarden_encrypted_migrator::setup_encrypted_migrator(&client);
        Self(client)
    }

    /// Like [`new_with_client_tokens`](Self::new_with_client_tokens), and presents
    /// `client_certificate` when the identity or API server requests client authentication.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new_with_client_tokens_and_certificate(
        settings: Option<bitwarden_core::ClientSettings>,
        tokens: Arc<dyn ClientManagedTokens>,
        managed_settings: &ManagedSettingsClient,
        client_certificate: Option<Arc<ClientCertificate>>,
    ) -> Self {
        let mut builder = Self::client_tokens_builder(settings, tokens, managed_settings);
        if let Some(certificate) = client_certificate {
            builder = builder.with_client_certificate(certificate);
        }
        Self(builder.build())
    }

    fn client_tokens_builder(
        settings: Option<bitwarden_core::ClientSettings>,
        tokens: Arc<dyn ClientManagedTokens>,
        managed_settings: &ManagedSettingsClient,
    ) -> ClientBuilder {
        let mut builder = ClientBuilder::new()
            .with_token_handler(ClientManagedTokenHandler::new(tokens))
            .with_middleware(vec![Arc::new(ReqwestTracingMiddleware)])
            .with_managed_profile(managed_settings.cell());
        if let Some(s) = settings {
            builder = builder.with_settings(s);
        }
        builder
    }

    /// Initialize a new instance of the SDK client with SDK managed state and sync handlers
    /// registered
    ///
    /// This will eventually replace `new` when the SDK fully owns sync on all clients.
    pub fn new_with_sync(settings: Option<bitwarden_core::ClientSettings>) -> Self {
        let client = Self::new(settings);

        let sync = client.sync();
        #[cfg(not(target_arch = "wasm32"))]
        sync.register_sync_handler(Arc::new(CryptoSyncHandler::new(client.0.clone())));
        sync.register_sync_handler(Arc::new(FolderSyncHandler::from_client(&client.0)));
        sync.register_sync_handler(Arc::new(SendSyncHandler::from_client(&client.0)));
        sync.register_sync_handler(Arc::new(PolicySyncHandler::from_client(&client.0)));

        // TODO: Add more sync handlers here!

        client
    }

    /// Platform operations
    pub fn platform(&self) -> bitwarden_core::platform::PlatformClient {
        self.0.platform()
    }

    /// Administrator-enforced settings operations.
    pub fn managed_settings(&self) -> ManagedSettingsClient {
        self.0.managed_settings()
    }

    /// Auth operations
    pub fn auth(&self) -> bitwarden_auth::AuthClient {
        self.0.auth_new()
    }

    /// Bitwarden licensed operations
    #[cfg(feature = "bitwarden-license")]
    pub fn commercial(&self) -> CommercialPasswordManagerClient {
        CommercialPasswordManagerClient::new(self.0.clone())
    }

    /// Crypto operations
    pub fn crypto(&self) -> bitwarden_core::key_management::CryptoClient {
        self.0.crypto()
    }

    /// Crypto cipher suite operations
    pub fn crypto_cipher_suite(&self) -> bitwarden_crypto_cipher_suite::CryptoCipherSuiteClient {
        self.0.crypto_cipher_suite()
    }

    /// Feature flag operations
    pub fn flags(&self) -> bitwarden_core::FlagsClient {
        self.0.flags()
    }

    /// Key management operations that run on every sync
    pub fn crypto_sync_handler(&self) -> bitwarden_crypto_sync_handler::CryptoSyncHandlerClient {
        self.0.crypto_sync_handler()
    }

    /// Background encrypted migrations of the account
    #[cfg(feature = "wasm")]
    pub fn encrypted_migrator(&self) -> bitwarden_encrypted_migrator::EncryptedMigratorClient {
        self.0.encrypted_migrator()
    }

    /// Operations that manage the cryptographic machinery of a user account, including key-rotation
    pub fn user_crypto_management(
        &self,
    ) -> bitwarden_user_crypto_management::UserCryptoManagementClient {
        self.0.user_crypto_management()
    }

    /// Operations that manage the cryptographic state of the user's organizations
    pub fn organization_crypto_management(
        &self,
    ) -> bitwarden_organization_crypto_management::OrganizationCryptoManagementClient {
        self.0.organization_crypto_management()
    }

    /// Vault item operations
    pub fn vault(&self) -> bitwarden_vault::VaultClient {
        self.0.vault()
    }

    /// Collection related operations.
    ///
    /// This is registered directly on the top-level client in addition to being nested under
    /// [`vault`](Self::vault); once all consumers have migrated to this accessor, the nested one
    /// will be removed.
    pub fn collections(&self) -> bitwarden_collections::collection_client::CollectionsClient {
        bitwarden_collections::collection_client::CollectionsClient::from_client(&self.0)
    }

    /// Exporter operations
    pub fn exporters(&self) -> bitwarden_exporters::ExporterClient {
        self.0.exporters()
    }

    /// Importer operations
    pub fn importers(&self) -> bitwarden_importers::ImporterClient {
        self.0.importers()
    }

    /// Generator operations
    pub fn generator(&self) -> bitwarden_generators::GeneratorClient {
        self.0.generator()
    }

    /// Send operations
    pub fn sends(&self) -> bitwarden_send::SendClient {
        self.0.sends()
    }

    /// Send sync handler operations
    pub fn send_sync_handler(&self) -> bitwarden_send::SendSyncHandlerClient {
        self.0.send_sync_handler()
    }

    /// Policy operations
    pub fn policies(&self) -> bitwarden_policies::PolicyClient {
        self.0.policies()
    }

    /// Operations on the current user's organizations
    pub fn organizations(&self) -> bitwarden_organizations::OrganizationsClient {
        self.0.organizations()
    }

    /// Organization invite link operations
    pub fn invite_link(&self) -> bitwarden_organization_invite_link::InviteLinkClient {
        self.0.invite_link()
    }

    /// Organization verified domain operations.
    pub fn organization_domains(
        &self,
    ) -> bitwarden_organization_domains::OrganizationDomainsClient {
        self.0.organization_domains()
    }

    /// Fingerprints of user and organization public keys.
    pub fn crypto_identity(&self) -> bitwarden_crypto_identity::CryptoIdentityClient {
        self.0.crypto_identity()
    }

    /// Emergency access operations, performed as the grantee.
    pub fn emergency_access(&self) -> bitwarden_emergency_access::EmergencyAccessClient {
        self.0.emergency_access()
    }

    /// Organization member administration operations.
    pub fn organization_users_management(
        &self,
    ) -> bitwarden_member_administration::OrganizationUsersManagementClient {
        self.0.organization_users_management()
    }

    /// Account recovery operations of the signed-in organization member.
    pub fn account_recovery_member(
        &self,
    ) -> bitwarden_organization_account_recovery::AccountRecoveryMemberClient {
        self.0.account_recovery_member()
    }

    /// Account recovery operations of an organization's administrator.
    pub fn account_recovery_administrator(
        &self,
    ) -> bitwarden_organization_account_recovery::AccountRecoveryAdministratorClient {
        self.0.account_recovery_administrator()
    }

    /// Sync operations
    pub fn sync(&self) -> bitwarden_sync::SyncClient {
        self.0.sync()
    }

    /// Returns true when the user's symmetric key is loaded into the key store.
    pub fn is_unlocked(&self) -> bool {
        use bitwarden_core::key_management::SymmetricKeySlotId;
        self.0
            .internal
            .get_key_store()
            .context()
            .has_symmetric_key(SymmetricKeySlotId::User)
    }

    /// Unlock operations
    pub fn unlock(&self) -> bitwarden_unlock::UnlockClient {
        self.0.unlock()
    }

    /// Write rehydration state to a StateRegistry.
    ///
    /// Delegates to [`Client::save_to_state`](bitwarden_core::Client::save_to_state).
    pub async fn save_to_state(
        data: SaveStateData,
        reg: &bitwarden_state::registry::StateRegistry,
    ) -> Result<(), RehydrationError> {
        bitwarden_core::Client::save_to_state(data, reg).await
    }

    /// Reconstruct a locked PasswordManagerClient from a populated StateRegistry.
    ///
    /// Delegates to [`Client::load_from_state`](bitwarden_core::Client::load_from_state).
    pub async fn load_from_state(
        token_handler: std::sync::Arc<dyn bitwarden_core::auth::auth_tokens::TokenHandler>,
        registry: bitwarden_state::registry::StateRegistry,
    ) -> Result<Self, RehydrationError> {
        let client = bitwarden_core::Client::load_from_state(token_handler, registry).await?;
        Ok(PasswordManagerClient(client))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn new_with_server_communication_config_constructs() {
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

        let _client = PasswordManagerClient::builder()
            .with_server_communication_config(Arc::new(MockCookieProvider))
            .build();
    }
}
