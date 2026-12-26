#![doc = include_str!("../README.md")]

uniffi::setup_scaffolding!();

mod key_creation;
mod key_loading;
mod key_sharing;
mod organization_invite;
mod seeder_client;
mod uniffi_support;
mod vault_encryption;

pub use key_creation::{
    KeyCreationClient, KeyCreationError, MasterPasswordRegistrationRequest,
    OrganizationKeysResponse, V1MasterPasswordRegistrationResponse,
};
pub use key_loading::{KeyLoadingClient, KeyLoadingError, OrganizationAccountKeys};
pub use key_sharing::{KeySharingClient, KeySharingError};
pub use organization_invite::{
    OrganizationInviteClient, OrganizationInviteError, OrganizationInviteResponse,
};
pub use seeder_client::SeederClient;
pub use vault_encryption::{VaultEncryptionClient, VaultEncryptionError};
