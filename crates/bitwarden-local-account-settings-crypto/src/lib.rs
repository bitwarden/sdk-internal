#![doc = include_str!("../README.md")]

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

mod local_account_settings;

pub use local_account_settings::{
    LocalAccountSettings, MalformedSealedLocalAccountSettingsError, SealLocalAccountSettingsError,
    SealedLocalAccountSettings, UnsealLocalAccountSettingsError,
};
