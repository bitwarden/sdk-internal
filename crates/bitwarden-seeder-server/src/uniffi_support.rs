//! UniFFI 0.32 support for the SDK types that this crate exports.
//!
//! This module is temporary. The SDK crates already export these types with their `uniffi` feature,
//! but that feature uses the workspace version of UniFFI, which `uniffi-bindgen-cs` does not
//! support yet. See the README for when to remove this module.
//!
//! The `remote` macros export the SDK types themselves, not copies. They need the definition of
//! each type again, and the compiler checks it against the SDK type.

use std::str::FromStr;

use bitwarden_core::{
    OrganizationId, UserId,
    key_management::{
        SignedSecurityState, account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::{EncString, SignedPublicKey};

uniffi::custom_type!(EncString, String, {
    remote,
    try_lift: |val| Ok(EncString::from_str(&val)?),
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(SignedPublicKey, String, {
    remote,
    try_lift: |val| Ok(SignedPublicKey::from_str(&val)?),
    lower: |obj| obj.into(),
});

uniffi::custom_type!(SignedSecurityState, String, {
    remote,
    try_lift: |val| Ok(SignedSecurityState::from_str(&val)?),
    lower: |obj| obj.into(),
});

uniffi::custom_type!(OrganizationId, String, {
    remote,
    try_lift: |val| Ok(OrganizationId::from_str(&val)?),
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(UserId, String, {
    remote,
    try_lift: |val| Ok(UserId::from_str(&val)?),
    lower: |obj| obj.to_string(),
});

#[uniffi::remote(Enum)]
pub enum WrappedAccountCryptographicState {
    V1 {
        private_key: EncString,
    },
    V2 {
        private_key: EncString,
        signed_public_key: SignedPublicKey,
        signing_key: EncString,
        security_state: SignedSecurityState,
    },
}
