//! # Composite ML-KEM
//!
//! A composite KEM's shared secret stays confidential as long as either component is secure.
//!
//! Implements [draft-ietf-lamps-pq-composite-kem-23].
//!
//! [`CompositeMlKem`] pairs a [`PostQuantumKem`] with a [`ClassicalKem`] and sets the combiner
//! label. [`CompositeKem`] implements the operations:
//!
//! ```text
//!   ek = mlkemPK   || tradPK
//!   dk = mlkemSeed || tradSK
//!   ct = mlkemCT   || tradCT
//!   ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)
//! ```
//!
//! The combiner omits `mlkemCT` ([§9.2.3]).
//!
//! [draft-ietf-lamps-pq-composite-kem-23]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23
//! [§9.2.3]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-9.2.3

use zeroize::Zeroizing;

use crate::CryptoError;

// The SDK consumes only MlKem1024EcdhP384; tests cover the other algorithms and components.
#[allow(dead_code)]
mod algorithms;
mod combiner;
#[allow(dead_code)]
mod ecdh;
#[allow(dead_code)]
mod mlkem;

#[allow(unused_imports)]
pub(crate) use self::{
    algorithms::{MlKem768EcdhP384, MlKem1024EcdhP384, MlKem1024EcdhP521},
    combiner::{
        CompositeDecapsulationKey, CompositeEncapsulationKey, CompositeKem, SharedSecret,
        kem_combiner,
    },
    ecdh::{EcdhP384, EcdhP521},
    mlkem::{MlKem768, MlKem1024},
};

#[cfg(test)]
mod tests;

/// Shared secret of one component KEM, before combining.
pub(crate) type ComponentSharedSecret = Zeroizing<Vec<u8>>;

/// Failure of a composite KEM operation.
///
/// ML-KEM decapsulation of a mangled ciphertext returns a pseudo-random shared secret, not an
/// error ([§3.5]).
///
/// [§3.5]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-3.5
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CompositeKemError {
    /// A serialized key or ciphertext had the wrong length.
    WrongLength {
        /// Expected length.
        expected: usize,
        /// Length that was supplied.
        actual: usize,
    },
    /// A component key or ciphertext had the right length but did not decode — a point off the
    /// curve, the point at infinity, or malformed DER.
    MalformedComponent,
}

impl From<CompositeKemError> for CryptoError {
    fn from(_: CompositeKemError) -> Self {
        CryptoError::InvalidKey
    }
}

/// The post-quantum half of a composite KEM: ML-KEM-768 or ML-KEM-1024 ([§3]).
///
/// The decapsulation key is serialized as the 64-byte seed `d || z` (FIPS 203 §7.1).
///
/// [§3]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-3
pub(crate) trait PostQuantumKem {
    /// Encapsulation (public) key.
    type EncapsulationKey: Clone + PartialEq;
    /// Decapsulation (private) key.
    type DecapsulationKey: Clone + zeroize::ZeroizeOnDrop;

    /// Serialized length of the encapsulation key.
    const ENCAPSULATION_KEY_LEN: usize;
    /// Serialized length of the ciphertext.
    const CIPHERTEXT_LEN: usize;
    /// Length of the private seed `d || z`.
    const SEED_LEN: usize;

    /// Decodes an encapsulation key from its FIPS 203 §7.2 byte encoding.
    fn decode_encapsulation_key(bytes: &[u8]) -> Result<Self::EncapsulationKey, CompositeKemError>;

    /// Expands the seed `d || z` into a decapsulation key.
    fn decapsulation_key_from_seed(
        seed: &[u8],
    ) -> Result<Self::DecapsulationKey, CompositeKemError>;

    /// Derives the matching encapsulation key.
    fn encapsulation_key(dk: &Self::DecapsulationKey) -> Self::EncapsulationKey;

    /// Encodes an encapsulation key per FIPS 203 §7.2.
    fn encode_encapsulation_key(ek: &Self::EncapsulationKey) -> Vec<u8>;

    /// Encapsulates to `ek`, returning the ciphertext and the shared secret.
    fn encapsulate(ek: &Self::EncapsulationKey) -> (Vec<u8>, ComponentSharedSecret);

    /// Recovers the shared secret from `ciphertext`.
    fn decapsulate(
        dk: &Self::DecapsulationKey,
        ciphertext: &[u8],
    ) -> Result<ComponentSharedSecret, CompositeKemError>;
}

/// The classical half of a composite KEM ([§2.2]).
///
/// [§2.2]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-2.2
pub(crate) trait ClassicalKem {
    /// Encapsulation (public) key.
    type EncapsulationKey: Clone + PartialEq;
    /// Decapsulation (private) key.
    type DecapsulationKey: Clone + zeroize::ZeroizeOnDrop;

    /// Serialized length of the encapsulation key. Fixed per algorithm.
    const ENCAPSULATION_KEY_LEN: usize;
    /// Serialized length of the ciphertext.
    const CIPHERTEXT_LEN: usize;

    /// Decodes an encapsulation key. For ECDH, this is an uncompressed SEC1 point ([§4]).
    ///
    /// [§4]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-4
    fn decode_encapsulation_key(bytes: &[u8]) -> Result<Self::EncapsulationKey, CompositeKemError>;

    /// Decodes a decapsulation key. For ECDH, this is a DER `ECPrivateKey` ([§4]).
    ///
    /// [§4]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-4
    fn decode_decapsulation_key(bytes: &[u8]) -> Result<Self::DecapsulationKey, CompositeKemError>;

    /// Derives the matching encapsulation key.
    fn encapsulation_key(dk: &Self::DecapsulationKey) -> Self::EncapsulationKey;

    /// Encodes an encapsulation key.
    fn encode_encapsulation_key(ek: &Self::EncapsulationKey) -> Vec<u8>;

    /// Encodes a decapsulation key.
    fn encode_decapsulation_key(dk: &Self::DecapsulationKey) -> Zeroizing<Vec<u8>>;

    /// Generates a fresh key pair.
    fn make_key_pair() -> (Self::EncapsulationKey, Self::DecapsulationKey);

    /// Encapsulates to `ek`, returning the ciphertext and the shared secret.
    fn encapsulate(
        ek: &Self::EncapsulationKey,
    ) -> Result<(Vec<u8>, ComponentSharedSecret), CompositeKemError>;

    /// Recovers the shared secret from `ciphertext`.
    fn decapsulate(
        dk: &Self::DecapsulationKey,
        ciphertext: &[u8],
    ) -> Result<ComponentSharedSecret, CompositeKemError>;
}

/// One registered composite algorithm: a component pair and a combiner label ([§6]).
///
/// [§6]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-6
pub(crate) trait CompositeMlKem {
    /// The ML-KEM component.
    type Pq: PostQuantumKem;
    /// The classical component.
    type Classical: ClassicalKem;

    /// Combiner label.
    const LABEL: &'static [u8];
}
