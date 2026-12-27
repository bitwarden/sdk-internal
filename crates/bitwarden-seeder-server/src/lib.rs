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
mod uniffi_support;
mod vault_encryption;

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
    AccessTokenResponse, SecretsManagerEncryptionClient, SecretsManagerEncryptionError,
};
pub use seeder_client::SeederClient;
pub use vault_encryption::{AttachmentEncryptRequest, VaultEncryptionClient, VaultEncryptionError};
