#![doc = include_str!("../README.md")]

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

mod crypto_identity_client;
mod fingerprint;
#[cfg(feature = "uniffi")]
mod uniffi_support;

pub use crypto_identity_client::{
    CryptoIdentityClient, CryptoIdentityClientExt, CryptoIdentityError, parse_public_key,
    verify_trust,
};
pub use fingerprint::{Fingerprint, FingerprintEntityType, FingerprintTrust};
