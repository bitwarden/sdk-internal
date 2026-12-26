//! UniFFI support for the SDK types that this crate exports.
//!
//! The `uniffi` feature of the SDK crates uses the workspace version of UniFFI. The `remote` macros
//! export the same types with the version that this crate pins. The compiler checks each definition
//! below against the SDK type.

use std::str::FromStr;

use bitwarden_core::key_management::{
    SignedSecurityState, account_cryptographic_state::WrappedAccountCryptographicState,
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
