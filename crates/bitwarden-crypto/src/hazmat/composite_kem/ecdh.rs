//! NIST-curve ECDH as the classical component of a composite KEM.
//!
//! The KEM is implemented with Diffie-Hellman: encapsulation generates an ephemeral key pair and
//! sends its public key as the ciphertext ([§2.2]).
//!
//! [§2.2]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-2.2

use zeroize::Zeroizing;

use super::{ClassicalKem, ComponentSharedSecret, CompositeKemError};

/// Implements [`ClassicalKem`] over one NIST curve from the primitives crate.
macro_rules! impl_ecdh {
    ($name:ident, $module:ident, $doc:expr) => {
        #[doc = $doc]
        pub(crate) struct $name;

        impl ClassicalKem for $name {
            type EncapsulationKey = bitwarden_crypto_primitives::$module::PublicKey;
            type DecapsulationKey = bitwarden_crypto_primitives::$module::SecretKey;

            const ENCAPSULATION_KEY_LEN: usize =
                bitwarden_crypto_primitives::$module::SEC1_UNCOMPRESSED_LEN;
            const CIPHERTEXT_LEN: usize = Self::ENCAPSULATION_KEY_LEN;

            fn decode_encapsulation_key(
                bytes: &[u8],
            ) -> Result<Self::EncapsulationKey, CompositeKemError> {
                // §4 requires an uncompressed point; `from_sec1_bytes` also accepts compressed
                // ones.
                if bytes.len() != Self::ENCAPSULATION_KEY_LEN {
                    return Err(CompositeKemError::WrongLength {
                        expected: Self::ENCAPSULATION_KEY_LEN,
                        actual: bytes.len(),
                    });
                }

                Self::EncapsulationKey::from_sec1_bytes(bytes)
                    .map_err(|_| CompositeKemError::MalformedComponent)
            }

            fn decode_decapsulation_key(
                bytes: &[u8],
            ) -> Result<Self::DecapsulationKey, CompositeKemError> {
                Self::DecapsulationKey::from_sec1_der(bytes)
                    .map_err(|_| CompositeKemError::MalformedComponent)
            }

            fn encapsulation_key(dk: &Self::DecapsulationKey) -> Self::EncapsulationKey {
                dk.public_key()
            }

            fn encode_encapsulation_key(ek: &Self::EncapsulationKey) -> Vec<u8> {
                ek.to_sec1_uncompressed().to_vec()
            }

            fn encode_decapsulation_key(dk: &Self::DecapsulationKey) -> Zeroizing<Vec<u8>> {
                dk.to_sec1_der()
                    .expect("a valid scalar always encodes as an ECPrivateKey")
            }

            fn make_key_pair() -> (Self::EncapsulationKey, Self::DecapsulationKey) {
                let secret_key = Self::DecapsulationKey::generate();

                (secret_key.public_key(), secret_key)
            }

            fn encapsulate(
                ek: &Self::EncapsulationKey,
            ) -> Result<(Vec<u8>, ComponentSharedSecret), CompositeKemError> {
                let ephemeral = Self::DecapsulationKey::generate();

                Ok((
                    Self::encode_encapsulation_key(&ephemeral.public_key()),
                    Zeroizing::new(ephemeral.diffie_hellman(ek).to_vec()),
                ))
            }

            fn decapsulate(
                dk: &Self::DecapsulationKey,
                ciphertext: &[u8],
            ) -> Result<ComponentSharedSecret, CompositeKemError> {
                let ephemeral_public = Self::decode_encapsulation_key(ciphertext)?;

                Ok(Zeroizing::new(
                    dk.diffie_hellman(&ephemeral_public).to_vec(),
                ))
            }
        }
    };
}

impl_ecdh!(EcdhP384, p384, "ECDH over NIST P-384.");
impl_ecdh!(EcdhP521, p521, "ECDH over NIST P-521.");
