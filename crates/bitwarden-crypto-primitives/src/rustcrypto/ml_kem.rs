//! Generates an ML-KEM backend over one RustCrypto parameter set.

/// Generates the `DecapsulationKey` and `EncapsulationKey` backend types for one parameter set.
macro_rules! ml_kem_backend {
    ($param_set:ty, $module:ident) => {
        use ml_kem::{
            Ciphertext, Decapsulate, Encapsulate, FromSeed, KeyExport, TryKeyInit,
            kem::{Decapsulator, Seed},
        };
        use zeroize::Zeroizing;

        use super::random::fill_bytes;
        use crate::{
            Error,
            random::SystemRng,
            $module::{SEED_LEN, SHARED_SECRET_LEN},
        };

        /// Seed and expanded key. The seed is kept because it is the serialized form.
        #[derive(Clone)]
        pub(crate) struct DecapsulationKey {
            seed: Zeroizing<[u8; SEED_LEN]>,
            key: Box<ml_kem::DecapsulationKey<$param_set>>,
        }

        // Both fields wipe themselves on drop.
        impl zeroize::ZeroizeOnDrop for DecapsulationKey {}
        const _: fn() = || {
            fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
            assert_zeroize_on_drop::<ml_kem::DecapsulationKey<$param_set>>();
        };

        impl DecapsulationKey {
            pub(crate) fn generate() -> Self {
                let mut seed = Zeroizing::new([0u8; SEED_LEN]);
                fill_bytes(seed.as_mut_slice());

                Self::from_seed(&seed)
            }

            pub(crate) fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
                // Fill the array in place so no unzeroized copy of the seed is left on the stack.
                let mut material = Zeroizing::new(Seed::<$param_set>::default());
                material.copy_from_slice(seed);

                let (key, _) = <$param_set as FromSeed>::from_seed(&material);

                let mut retained = Zeroizing::new([0u8; SEED_LEN]);
                retained.copy_from_slice(seed);

                Self {
                    seed: retained,
                    key: Box::new(key),
                }
            }

            pub(crate) fn seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
                self.seed.clone()
            }

            pub(crate) fn encapsulation_key(&self) -> EncapsulationKey {
                EncapsulationKey(Box::new(
                    Decapsulator::encapsulation_key(&*self.key).clone(),
                ))
            }

            pub(crate) fn decapsulate(
                &self,
                ciphertext: &[u8],
            ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, Error> {
                let ciphertext = Ciphertext::<$param_set>::try_from(ciphertext)
                    .map_err(|_| Error::InvalidParameters)?;

                // ML-KEM rejects implicitly: a mangled ciphertext yields a pseudo-random shared
                // secret rather than an error (FIPS 203 §7.3).
                Ok(Zeroizing::new(self.key.decapsulate(&ciphertext).into()))
            }
        }

        #[derive(Clone, PartialEq, Eq)]
        pub(crate) struct EncapsulationKey(Box<ml_kem::EncapsulationKey<$param_set>>);

        impl EncapsulationKey {
            pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                let key = ml_kem::Key::<ml_kem::EncapsulationKey<$param_set>>::try_from(bytes)
                    .map_err(|_| Error::InvalidKey)?;

                TryKeyInit::new(&key)
                    .map(|key| Self(Box::new(key)))
                    .map_err(|_| Error::InvalidKey)
            }

            pub(crate) fn to_bytes(&self) -> Vec<u8> {
                self.0.to_bytes().to_vec()
            }

            pub(crate) fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>) {
                let (ciphertext, shared_secret) = self.0.encapsulate_with_rng(&mut SystemRng);

                (ciphertext.to_vec(), Zeroizing::new(shared_secret.into()))
            }
        }
    };
}
