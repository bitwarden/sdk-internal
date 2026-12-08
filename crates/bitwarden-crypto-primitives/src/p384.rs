//! NIST P-384 key generation.
//!
//! This module only generates keys and serializes them as PKCS#8, which is what P-384 passkeys
//! need: the passkey authenticator signs with the key through passkey-rs.
//!
//! TODO: Continue expanding this module until it matches [`crate::p256`]: scalar and PKCS#8
//! parsing, public keys with their SEC1 encodings, and ECDH, together with Wycheproof coverage.

use zeroize::Zeroizing;

use crate::{Error, backend};

/// P-384 secret scalar. Zeroized on drop.
pub struct SecretKey(backend::p384::SecretKey);

impl zeroize::ZeroizeOnDrop for SecretKey where backend::p384::SecretKey: zeroize::ZeroizeOnDrop {}

impl SecretKey {
    /// Generates a fresh key.
    pub fn generate() -> Self {
        Self(backend::p384::SecretKey::generate())
    }

    /// Serializes as PKCS#8 `PrivateKeyInfo`.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0.to_pkcs8_der()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PKCS#8 prefix of a P-384 key up to the 48-byte scalar: version 0, `id-ecPublicKey` with the
    /// `secp384r1` named curve, and the header of the SEC1 `ECPrivateKey` that carries the scalar.
    const PKCS8_PREFIX: [u8; 35] = [
        0x30, 0x81, 0xb6, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04, 0x81, 0x9e, 0x30, 0x81, 0x9b,
        0x02, 0x01, 0x01, 0x04, 0x30,
    ];

    #[test]
    fn generated_key_serializes_as_p384_pkcs8() {
        let pkcs8 = SecretKey::generate().to_pkcs8_der().expect("encodes");

        assert_eq!(pkcs8.len(), 185);
        assert_eq!(pkcs8[..PKCS8_PREFIX.len()], PKCS8_PREFIX);
    }

    #[test]
    fn generated_keys_differ() {
        let a = SecretKey::generate().to_pkcs8_der().expect("encodes");
        let b = SecretKey::generate().to_pkcs8_der().expect("encodes");

        assert_ne!(*a, *b);
    }
}
