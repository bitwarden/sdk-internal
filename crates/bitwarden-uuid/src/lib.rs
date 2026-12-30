#![doc = include_str!("../README.md")]

pub use bitwarden_uuid_macro::uuid_newtype;

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

#[cfg(feature = "uniffi")]
mod uniffi_support;

uuid_newtype!(pub OrganizationId);
uuid_newtype!(pub ProviderId);
uuid_newtype!(pub UserId);
