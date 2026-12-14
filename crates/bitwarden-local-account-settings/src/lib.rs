#![doc = include_str!("../README.md")]

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

mod compare_for_test;
mod local_account_settings_client;

pub use bitwarden_local_account_settings_crypto::{
    LocalAccountSettings, SealLocalAccountSettingsError,
};
pub use compare_for_test::{
    ExpectedLocalAccountSettings, LocalAccountSettingComparison, LocalAccountSettingsComparison,
};
pub use local_account_settings_client::{
    LocalAccountSettingsClient, LocalAccountSettingsClientExt,
};
