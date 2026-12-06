/// Generates an ML-KEM module body: the fixed lengths, a decapsulation key held as its seed, and
/// an encapsulation key.
macro_rules! ml_kem_module {
    ($module:ident, $encapsulation_key_len:expr, $ciphertext_len:expr) => {
        use zeroize::Zeroizing;

        use crate::{Error, backend};

        /// Private seed length in bytes: `d || z`, the serialized private key of FIPS 203 §7.1.
        pub const SEED_LEN: usize = 64;
        /// Encapsulation key length in bytes.
        pub const ENCAPSULATION_KEY_LEN: usize = $encapsulation_key_len;
        /// Ciphertext length in bytes.
        pub const CIPHERTEXT_LEN: usize = $ciphertext_len;
        /// Shared secret length in bytes.
        pub const SHARED_SECRET_LEN: usize = 32;

        /// Decapsulation (private) key. Zeroized on drop.
        #[derive(Clone)]
        pub struct DecapsulationKey(backend::$module::DecapsulationKey);

        impl zeroize::ZeroizeOnDrop for DecapsulationKey where
            backend::$module::DecapsulationKey: zeroize::ZeroizeOnDrop
        {
        }

        impl DecapsulationKey {
            /// Generates a fresh key.
            pub fn generate() -> Self {
                Self(backend::$module::DecapsulationKey::generate())
            }

            /// Expands a key from its seed.
            pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
                Self(backend::$module::DecapsulationKey::from_seed(seed))
            }

            /// Returns the seed.
            pub fn seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
                self.0.seed()
            }

            /// Returns the matching encapsulation key.
            pub fn encapsulation_key(&self) -> EncapsulationKey {
                EncapsulationKey(self.0.encapsulation_key())
            }

            /// Recovers the shared secret from `ciphertext`.
            ///
            /// Returns [`Error::InvalidParameters`] when the ciphertext has the wrong length. A
            /// wrong ciphertext still leads to a decapsulated (pseudo-random) secret
            /// (FIPS 203 §7.3).
            pub fn decapsulate(
                &self,
                ciphertext: &[u8],
            ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, Error> {
                self.0.decapsulate(ciphertext)
            }
        }

        /// Encapsulation (public) key.
        #[derive(Clone, PartialEq, Eq)]
        pub struct EncapsulationKey(backend::$module::EncapsulationKey);

        impl EncapsulationKey {
            /// Parses an encapsulation key (FIPS 203 §7.2).
            ///
            /// Returns [`Error::InvalidKey`] when the key has the wrong length or a coefficient is
            /// not reduced modulo `q`.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                backend::$module::EncapsulationKey::from_bytes(bytes).map(Self)
            }

            /// Returns the encoded encapsulation key.
            pub fn to_bytes(&self) -> Vec<u8> {
                self.0.to_bytes()
            }

            /// Encapsulates to this key, returning the ciphertext and the shared secret.
            pub fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>) {
                self.0.encapsulate()
            }
        }
    };
}
