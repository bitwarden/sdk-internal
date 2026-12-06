/// Generates a NIST-curve module body: scalar and point lengths, a secret key with its encodings
/// and ECDH, a public key, and tests covering agreement and encoding round trips.
macro_rules! nist_curve_module {
    ($module:ident, $scalar_len:expr, $zero_scalar:expr, $order:expr) => {
        use zeroize::Zeroizing;

        use crate::{Error, backend};

        /// Secret scalar length in bytes.
        pub const SCALAR_LEN: usize = $scalar_len;
        /// Uncompressed SEC1 point length in bytes (`0x04 || x || y`).
        pub const SEC1_UNCOMPRESSED_LEN: usize = 1 + 2 * SCALAR_LEN;

        /// Secret scalar. Zeroized on drop.
        #[derive(Clone)]
        pub struct SecretKey(backend::$module::SecretKey);

        impl zeroize::ZeroizeOnDrop for SecretKey where
            backend::$module::SecretKey: zeroize::ZeroizeOnDrop
        {
        }

        impl SecretKey {
            /// Generates a fresh key.
            pub fn generate() -> Self {
                Self(backend::$module::SecretKey::generate())
            }

            /// Builds a key from a big-endian scalar.
            pub fn from_bytes(scalar: &[u8; SCALAR_LEN]) -> Result<Self, Error> {
                backend::$module::SecretKey::from_bytes(scalar).map(Self)
            }

            /// Returns the big-endian scalar.
            pub fn to_bytes(&self) -> Zeroizing<[u8; SCALAR_LEN]> {
                self.0.to_bytes()
            }

            /// Parses a PKCS#8 `PrivateKeyInfo`.
            pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
                backend::$module::SecretKey::from_pkcs8_der(der).map(Self)
            }

            /// Serializes as PKCS#8 `PrivateKeyInfo`.
            pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
                self.0.to_pkcs8_der()
            }

            /// Parses a SEC1 `ECPrivateKey`, with or without the optional public key field.
            pub fn from_sec1_der(der: &[u8]) -> Result<Self, Error> {
                backend::$module::SecretKey::from_sec1_der(der).map(Self)
            }

            /// Serializes as a SEC1 `ECPrivateKey` carrying the named curve and omitting the
            /// optional public key field.
            pub fn to_sec1_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
                self.0.to_sec1_der()
            }

            /// Returns the matching public key.
            pub fn public_key(&self) -> PublicKey {
                PublicKey(self.0.public_key())
            }

            /// ECDH with `peer`. Returns the shared point's x-coordinate.
            pub fn diffie_hellman(&self, peer: &PublicKey) -> Zeroizing<[u8; SCALAR_LEN]> {
                self.0.diffie_hellman(&peer.0)
            }
        }

        /// Public point.
        #[derive(Clone, PartialEq, Eq)]
        pub struct PublicKey(backend::$module::PublicKey);

        impl PublicKey {
            /// Parses a SEC1 point (compressed or uncompressed).
            pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self, Error> {
                backend::$module::PublicKey::from_sec1_bytes(bytes).map(Self)
            }

            /// Returns the uncompressed SEC1 encoding.
            pub fn to_sec1_uncompressed(&self) -> [u8; SEC1_UNCOMPRESSED_LEN] {
                self.0.to_sec1_uncompressed()
            }
        }

        #[cfg(test)]
        mod tests {
            use super::*;
            use crate::test_vectors::array;

            #[test]
            fn ecdh_agrees() {
                let (a, b) = (SecretKey::generate(), SecretKey::generate());
                assert_eq!(
                    *a.diffie_hellman(&b.public_key()),
                    *b.diffie_hellman(&a.public_key())
                );
            }

            #[test]
            fn encodings_roundtrip() {
                let key = SecretKey::generate();

                let pkcs8 = key.to_pkcs8_der().expect("encodes");
                assert_eq!(
                    *SecretKey::from_pkcs8_der(&pkcs8)
                        .expect("parses")
                        .to_bytes(),
                    *key.to_bytes()
                );

                let sec1 = key.to_sec1_der().expect("encodes");
                assert_eq!(
                    *SecretKey::from_sec1_der(&sec1).expect("parses").to_bytes(),
                    *key.to_bytes()
                );

                let point = key.public_key().to_sec1_uncompressed();
                assert!(PublicKey::from_sec1_bytes(&point).expect("valid") == key.public_key());
            }

            /// Zero is not a valid scalar, and neither is the group order `n`.
            #[test]
            fn rejects_out_of_range_scalars() {
                assert_eq!(
                    SecretKey::from_bytes(&array($zero_scalar)).err(),
                    Some(Error::InvalidKey)
                );
                assert_eq!(
                    SecretKey::from_bytes(&array($order)).err(),
                    Some(Error::InvalidKey)
                );
            }
        }
    };
}
