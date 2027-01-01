#![doc = include_str!("../README.md")]

uniffi::setup_scaffolding!();

mod key_creation;
mod key_loading;
mod key_sharing;
mod master_password;
mod organization_invite;
mod provider;
#[cfg(feature = "bitwarden-license")]
mod secrets_manager;
mod seeder_client;
mod ssh_key;
mod uniffi_support;
mod vault_crypto;

pub use key_creation::{
    KeyCreationClient, KeyCreationError, MasterPasswordRegistrationRequest,
    OrganizationKeysResponse, V1MasterPasswordRegistrationResponse,
};
pub use key_loading::{KeyLoadingClient, KeyLoadingError, OrganizationAccountKeys};
pub use key_sharing::{KeySharingClient, KeySharingError};
pub use master_password::{KdfChangeError, KdfChangeResponse, MasterPasswordClient};
pub use organization_invite::{
    OrganizationInviteClient, OrganizationInviteError, OrganizationInviteResponse,
};
pub use provider::{ProviderClient, ProviderError};
#[cfg(feature = "bitwarden-license")]
pub use secrets_manager::{
    AccessTokenResponse, SecretsManagerCryptoClient, SecretsManagerCryptoError,
};
pub use seeder_client::SeederClient;
pub use ssh_key::{SshKeyAlgorithm, SshKeyClient, SshKeyError};
pub use vault_crypto::{AttachmentEncryptRequest, VaultCryptoClient, VaultCryptoError};
