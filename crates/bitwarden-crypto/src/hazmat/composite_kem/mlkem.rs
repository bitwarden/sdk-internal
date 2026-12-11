//! ML-KEM as the post-quantum component of a composite KEM.

use zeroize::Zeroizing;

use super::{ComponentSharedSecret, CompositeKemError, PostQuantumKem};

/// Implements [`PostQuantumKem`] over one ML-KEM parameter set from the primitives crate.
macro_rules! impl_ml_kem {
    ($name:ident, $module:ident, $doc:expr) => {
        #[doc = $doc]
        pub(crate) struct $name;

        impl PostQuantumKem for $name {
            type EncapsulationKey = bitwarden_crypto_primitives::$module::EncapsulationKey;
            type DecapsulationKey = bitwarden_crypto_primitives::$module::DecapsulationKey;

            const ENCAPSULATION_KEY_LEN: usize =
                bitwarden_crypto_primitives::$module::ENCAPSULATION_KEY_LEN;
            const CIPHERTEXT_LEN: usize = bitwarden_crypto_primitives::$module::CIPHERTEXT_LEN;
            const SEED_LEN: usize = bitwarden_crypto_primitives::$module::SEED_LEN;

            fn decode_encapsulation_key(
                bytes: &[u8],
            ) -> Result<Self::EncapsulationKey, CompositeKemError> {
                if bytes.len() != Self::ENCAPSULATION_KEY_LEN {
                    return Err(CompositeKemError::WrongLength {
                        expected: Self::ENCAPSULATION_KEY_LEN,
                        actual: bytes.len(),
                    });
                }

                Self::EncapsulationKey::from_bytes(bytes)
                    .map_err(|_| CompositeKemError::MalformedComponent)
            }

            fn decapsulation_key_from_seed(
                seed: &[u8],
            ) -> Result<Self::DecapsulationKey, CompositeKemError> {
                let seed: &[u8; bitwarden_crypto_primitives::$module::SEED_LEN] =
                    seed.try_into()
                        .map_err(|_| CompositeKemError::WrongLength {
                            expected: Self::SEED_LEN,
                            actual: seed.len(),
                        })?;

                Ok(Self::DecapsulationKey::from_seed(seed))
            }

            fn encapsulation_key(dk: &Self::DecapsulationKey) -> Self::EncapsulationKey {
                dk.encapsulation_key()
            }

            fn encode_encapsulation_key(ek: &Self::EncapsulationKey) -> Vec<u8> {
                ek.to_bytes()
            }

            fn encapsulate(ek: &Self::EncapsulationKey) -> (Vec<u8>, ComponentSharedSecret) {
                let (ciphertext, shared_secret) = ek.encapsulate();

                (ciphertext, Zeroizing::new(shared_secret.to_vec()))
            }

            fn decapsulate(
                dk: &Self::DecapsulationKey,
                ciphertext: &[u8],
            ) -> Result<ComponentSharedSecret, CompositeKemError> {
                let shared_secret =
                    dk.decapsulate(ciphertext)
                        .map_err(|_| CompositeKemError::WrongLength {
                            expected: Self::CIPHERTEXT_LEN,
                            actual: ciphertext.len(),
                        })?;

                Ok(Zeroizing::new(shared_secret.to_vec()))
            }
        }
    };
}

impl_ml_kem!(
    MlKem768,
    ml_kem_768,
    "ML-KEM-768, paired with the 128-bit-classical-security traditional algorithms."
);
impl_ml_kem!(
    MlKem1024,
    ml_kem_1024,
    "ML-KEM-1024, paired with the 192-bit-and-above traditional algorithms."
);
