#![doc = include_str!("../README.md")]

mod local_account_settings_client;

pub use bitwarden_local_account_settings_crypto::{
    LocalAccountSettings, SealLocalAccountSettingsError,
};
pub use local_account_settings_client::{
    LocalAccountSettingsClient, LocalAccountSettingsClientExt,
};
