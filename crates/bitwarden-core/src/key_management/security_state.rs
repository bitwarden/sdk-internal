//! Security state is a signed object that attests to a user's (or later an organization's) security
//! state. The security goal is to prevent downgrades of specific features within the user's account
//! by the server / a networked attacker with TLS introspection access.
//!
//! A security state contains a security version. Based on this version, features can be disabled.
//! Since the server cannot sign a security state, it can no longer downgrade the feature, because
//! it cannot produce an arbitrary valid signed security state.
//!
//! Note: A long-term compromised server can record the security state of a user, and then replay
//! this specific state, or the entire account to downgrade users to previous states. This can be
//! prevented per logged in session by the client, and for bootstrapping a client by
//! using an extended login-with-device protocol.
//!
//! To utilize the security state to disable a feature the following steps are taken:
//! 1. Assume: Feature with format version A is insecure, and cannot be changed by simple mutation
//! 2. A new, safe format version B is introduced, and an upgrade path created
//! 3. The upgrade path is made mandatory
//! 4. After upgrades are run, the sdk validates that all items are in format version B, and the
//!    security state can be updated to contain the security version N+1
//! 5. The client, given a security state with security version N+1 will reject all items that are
//!    in format version A.

use std::{fmt::Debug, str::FromStr};

use bitwarden_crypto::{
    CoseSerializable, CoseSign1Bytes, CryptoError, EncodingError, KeySlotIds, KeyStoreContext,
    SignedObject, SigningNamespace, VerifyingKey,
};
use bitwarden_encoding::{B64, FromStrVisitor};
use serde::{Deserialize, Serialize};

/// Icon URI hashes are enforced starting with this security state version.
pub const MINIMUM_ENFORCE_ICON_URI_HASH_VERSION: u64 = 2;

/// Cipher blob encryption is enabled starting with this security state version.
pub const BLOB_SECURITY_VERSION: u64 = 2;

#[cfg(feature = "wasm")]
#[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
const TS_CUSTOM_TYPES: &'static str = r#"
export type SignedSecurityState = string;
"#;

/// The security state is a signed object attesting to the security state of a user.
///
/// It contains a version, which can only ever increment. Based on the version, old formats and
/// features are blocked. This prevents a server from downgrading a user's account features, because
/// only the user can create this signed object.
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityState {
    /// The version of the security state gates feature availability. It can only ever be
    /// incremented. Components can use it to gate format support of specific formats (like
    /// item url hashes).
    version: u64,
}

impl Default for SecurityState {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityState {
    /// Initialize a new `SecurityState` for the given user ID, to the lowest version possible.
    /// The user needs to be a v2 encryption user.
    pub fn new() -> Self {
        SecurityState { version: 2 }
    }

    /// Returns the version of the security state
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Signs the `SecurityState` with the provided signing key ID from the context.
    pub fn sign<Ids: KeySlotIds>(
        &self,
        signing_key_id: Ids::Signing,
        ctx: &mut KeyStoreContext<Ids>,
    ) -> Result<SignedSecurityState, CryptoError> {
        Ok(SignedSecurityState(ctx.sign(
            signing_key_id,
            &self,
            &SigningNamespace::SecurityState,
        )?))
    }
}

/// A signed and serialized `SecurityState` object.
#[derive(Clone, PartialEq)]
pub struct SignedSecurityState(pub(crate) SignedObject);

impl Debug for SignedSecurityState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug_struct = f.debug_struct("SignedSecurityState");

        if let Ok(signed_by) = self.0.signed_by_id() {
            debug_struct.field("signed_by", &signed_by);
        }
        if let Some(state) = self
            .0
            .dangerous_unverified_decode_do_not_use_except_for_debug_logs::<SecurityState>()
        {
            debug_struct.field("version", &state.version);
        }

        debug_struct.finish()
    }
}

impl SignedSecurityState {
    /// Verifies the signature of the `SignedSecurityState` using the provided `VerifyingKey`.
    pub fn verify_and_unwrap(
        self,
        verifying_key: &VerifyingKey,
    ) -> Result<SecurityState, CryptoError> {
        self.0
            .verify_and_unwrap(verifying_key, &SigningNamespace::SecurityState)
    }
}

impl From<SignedSecurityState> for CoseSign1Bytes {
    fn from(val: SignedSecurityState) -> Self {
        val.0.to_cose()
    }
}

impl TryFrom<&CoseSign1Bytes> for SignedSecurityState {
    type Error = EncodingError;
    fn try_from(bytes: &CoseSign1Bytes) -> Result<Self, EncodingError> {
        Ok(SignedSecurityState(SignedObject::from_cose(bytes)?))
    }
}

impl From<&SignedSecurityState> for String {
    fn from(val: &SignedSecurityState) -> Self {
        val.to_owned().into()
    }
}

impl From<SignedSecurityState> for String {
    fn from(val: SignedSecurityState) -> Self {
        let bytes: CoseSign1Bytes = val.into();
        B64::from(bytes.as_ref()).to_string()
    }
}

impl FromStr for SignedSecurityState {
    type Err = EncodingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = B64::try_from(s).map_err(|_| EncodingError::InvalidBase64Encoding)?;
        Self::try_from(&CoseSign1Bytes::from(&bytes))
    }
}

impl<'de> Deserialize<'de> for SignedSecurityState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_str(FromStrVisitor::new())
    }
}

impl serde::Serialize for SignedSecurityState {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let b64_serialized_signed_public_key: String = self.clone().into();
        serializer.serialize_str(&b64_serialized_signed_public_key)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{CoseKeyBytes, KeyStore, SignatureAlgorithm, SigningKey};

    use super::*;
    use crate::key_management::KeySlotIds;

    const TEST_SIGNED_SECURITY_STATE: &str = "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";
    const TEST_VERIFYING_KEY: &str = "pQEHAlCUtfc9IVVFoav7f1vqonNYAzgvBIECIFkFIBAgbd6vGDN3Axvxi2tPqUSEXbwpR02cf/oomAGu7Kn0OzX43mOWJXJ4anDmoNUBPqBPFY7zlaPeTK67uCQRJUfBB33K89AhEN3vhClrLM2wRQVCb4exTpeHpRrleNS4goeYG6kYMf31O758Ql4ORQ+1E+uD5BA9X1D/ux3QZMnCAzguQ/XrmsAewB583JIVsYa6dqfW4RHT3cb+04OP1Cof53Ja/xRNbBRPAOczMNn7NWubQpZgoeqzGrZZdIU1TTbaN6WPZ9PGrKZswHW95JmyCjl12eNBX1HGkGHpemUHSHYIKkLWbl9/ZEnOf1hcVZy1RHN7Vbvt4kDi9LHpyz1WYEs0S+rJPPtS0Ne9fk+NYKNwY6bWX+upsy/IM8McTY9ayBB8Ybeo0AYsUs73xEwIbtDron2eFuRbg5MKYMqk9FF+Ksr7zq4mE5SFpo6VuY53U650Ygr9dvhJj8o8r9UKXabNTKNs9t3HozkAUm83ESy0gmxIdRON0x3jBjLElaoQbr46+XILJfkk+4zI+88AuvhBWE0ffpohHe2GFpvz6M1bSdhKsxKfllzL6V1FNUWAGAvPtL3IP39r/z2lsWfSbJLXEEKpbbdCoHcpZECGhfH4Yap4W671XWRrAurn2pWxiLmcD7JAajnU3PRKZDyafFDmN7rUQE3753jApusyx1X6yAuQtWgDTYQv8esOrGGiLUsNw0v49BEWKf1sSgg8pSXamDvwxuA50+0hJ4CqPBoTa5oEGuSZhHbFOy08SSv+7z8BF9g28VZ1XeAyaV/8dbIoBYwU5XymONkiykkf2zNWjB4lIZxbCZONVpNaYYjFdir+y/yx0oVnOdh2Z9oEMrFoCZkZwjU8YUrW4AKcf1utwiIy1jO5EV3ZYkt+xsarWxGUS99LBKuOVJ7RYJXVHunKNap/Etno+E2lPhhvaPtRVKtlV5TpuaFQvC/qU6QRjGR1CfRBtey1exgTxoEf0rNOhHUdGtuwsPv202rFuSyp4AyJNvJ7jqrklYQM1N4AVz8tkQkwPj48xw0PRaLz6L0+iqYFa/5SLAXbwdW5xWOlpLSr/Q7BbuplvXpeY0rNNerBM7yI7L2pImJ4P/69NDtI9tw7FTkHp9sWcWc+pIm1uqha/J9/i7anCrrgUz96X4BpVV9N+9AkkT+DJo7DzhxDm40xEVXTaT3i8NYrwMdIpVhS81t9buXy4BJMvg82k6wCKTWLGOtu3kZL19aFmYx1CD594aUG1+TblXN2oMYqhJh4e1YfUmw0WCUZO53ynftsY3YUPerc6PDVg4MEKAi3pa2FbGQ1ejBNiytxQBzADGTQpYRL0UAF06SywSjNeHGEmNbIe5eQ1/OwRma6ysNqm7/Yrbf98Ro4MTjqaXoUvn66I9DVvZKu25gVFkqqiv7RcWBTyjWOziq7c+ifOFSgUT+2dIGkUhlj4U62ItgliAxVcOUNpkecBtPIetniDj3ONN+/1TFh/7s594sZTC9O5kInLB8pnqGSdj1LsjiISfHTUOKRtbWGOChU3KW98lZLdVktILGQMpcY2biDLc29jbvmC/f8uIjHZ6FtBU6uksx1UpvGGemQLURFo19F1PjXua4iGXw9N66l8aWlS7xLm4xlLxIpwfTV5c0LgVAc+rg3GFuSV4Bzqe2QVjhvMwRLOPYMnqIS51kYqxK5nrQ7jQfhblwVUQrCG/KDrnhkiTHX8TKKo9USVsXpl1ezk6la2G54F6tPUExaR1g=";

    #[test]
    #[ignore = "Manual test for debug logs"]
    fn test_security_state_debug_logs() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let security_state = SecurityState::new();
        let signing_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
        let key = ctx.add_local_signing_key(signing_key.clone());
        let signed_security_state = security_state.sign(key, &mut ctx).unwrap();

        println!("{:?}", signed_security_state);
    }

    #[test]
    #[ignore = "Make test vectors"]
    fn test_make_test_vector() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let security_state = SecurityState::new();
        let signing_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
        let key = ctx.add_local_signing_key(signing_key.clone());
        let signed_security_state = security_state.sign(key, &mut ctx).unwrap();
        let verifying_key = signing_key.to_verifying_key();

        println!(
            "const TEST_SIGNED_SECURITY_STATE: &str = \"{}\";",
            String::from(&signed_security_state)
        );
        println!(
            "const TEST_VERIFYING_KEY: &str = \"{}\";",
            B64::from(verifying_key.to_cose())
        );
    }

    #[test]
    fn test_security_state_signing() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let security_state = SecurityState::new();
        let signing_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
        let key = ctx.add_local_signing_key(signing_key.clone());
        let signed_security_state = security_state.sign(key, &mut ctx).unwrap();

        let verifying_key = signing_key.to_verifying_key();
        let verified_security_state = signed_security_state
            .verify_and_unwrap(&verifying_key)
            .unwrap();

        assert_eq!(verified_security_state.version(), 2);
    }

    #[test]
    fn test_stable_testvector() {
        let b64 = B64::try_from(TEST_VERIFYING_KEY).unwrap();
        let verifying_key = VerifyingKey::from_cose(&CoseKeyBytes::from(&b64)).unwrap();
        let signed_security_state =
            SignedSecurityState::from_str(TEST_SIGNED_SECURITY_STATE).unwrap();
        let verified_security_state = signed_security_state
            .verify_and_unwrap(&verifying_key)
            .unwrap();

        assert_eq!(verified_security_state.version(), 2);
    }
}
