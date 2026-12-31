//! Implements the combiner for [draft-ietf-lamps-pq-composite-kem].
//!
//! [draft-ietf-lamps-pq-composite-kem]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23

use std::marker::PhantomData;

use bitwarden_crypto_primitives::sha3_256::{DIGEST_LEN, Sha3_256};
use rand::Rng;
use zeroize::Zeroizing;

use super::{ClassicalKem, CompositeKemError, CompositeMlKem, PostQuantumKem};

/// Length of the composite shared secret.
pub(crate) const SHARED_SECRET_LEN: usize = DIGEST_LEN;

/// The composite shared secret.
pub(crate) type SharedSecret = Zeroizing<[u8; SHARED_SECRET_LEN]>;

/// Derives the composite shared secret from both components ([§3.4]):
///
/// ```text
/// ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)
/// ```
///
/// # FIPS compliance
///
/// This is the key combiner of [SP 800-227] (equation 14), instantiated with the one-step key
/// derivation of [SP 800-56C Rev. 2] and SHA3-256. SP 800-227 requires at least one shared secret
/// from an approved scheme. ML-KEM ([FIPS 203]) is the approved scheme.
///
/// NIST deprecates ECDH on P-384 and P-521 after December 31, 2028 ([transition timelines]). From
/// then on, we attribute no security to ECDH, and the composite relies on ML-KEM alone.
///
/// [§3.4]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-3.4
/// [SP 800-227]: https://csrc.nist.gov/pubs/sp/800/227/final
/// [SP 800-56C Rev. 2]: https://csrc.nist.gov/pubs/sp/800/56/c/r2/final
/// [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final
/// [transition timelines]: https://csrc.nist.gov/projects/crypto-transitions/timelines
pub(crate) fn kem_combiner(
    mlkem_ss: &[u8],
    trad_ss: &[u8],
    trad_ct: &[u8],
    trad_pk: &[u8],
    label: &[u8],
) -> SharedSecret {
    let mut hasher = Sha3_256::new();
    hasher.update(mlkem_ss);
    hasher.update(trad_ss);
    hasher.update(trad_ct);
    hasher.update(trad_pk);
    hasher.update(label);

    Zeroizing::new(hasher.finalize())
}

/// Splits `bytes` after `prefix_len`, rejecting anything shorter.
fn split_at_checked(bytes: &[u8], prefix_len: usize) -> Result<(&[u8], &[u8]), CompositeKemError> {
    bytes
        .split_at_checked(prefix_len)
        .ok_or(CompositeKemError::WrongLength {
            expected: prefix_len,
            actual: bytes.len(),
        })
}

/// Rejects `bytes` unless it is exactly `expected` long.
fn check_len(bytes: &[u8], expected: usize) -> Result<(), CompositeKemError> {
    if bytes.len() != expected {
        return Err(CompositeKemError::WrongLength {
            expected,
            actual: bytes.len(),
        });
    }

    Ok(())
}

/// Composite encapsulation (public) key, serialized as `mlkemPK || tradPK` ([§4.1]).
///
/// [§4.1]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-4.1
pub(crate) struct CompositeEncapsulationKey<A: CompositeMlKem> {
    pq: <A::Pq as PostQuantumKem>::EncapsulationKey,
    classical: <A::Classical as ClassicalKem>::EncapsulationKey,
}

impl<A: CompositeMlKem> Clone for CompositeEncapsulationKey<A> {
    fn clone(&self) -> Self {
        Self {
            pq: self.pq.clone(),
            classical: self.classical.clone(),
        }
    }
}

impl<A: CompositeMlKem> PartialEq for CompositeEncapsulationKey<A> {
    fn eq(&self, other: &Self) -> bool {
        self.pq == other.pq && self.classical == other.classical
    }
}

impl<A: CompositeMlKem> CompositeEncapsulationKey<A> {
    /// Total serialized length.
    pub(crate) const LEN: usize =
        A::Pq::ENCAPSULATION_KEY_LEN + A::Classical::ENCAPSULATION_KEY_LEN;

    /// Parses `mlkemPK || tradPK`.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, CompositeKemError> {
        check_len(bytes, Self::LEN)?;
        let (pq, classical) = split_at_checked(bytes, A::Pq::ENCAPSULATION_KEY_LEN)?;

        Ok(Self {
            pq: A::Pq::decode_encapsulation_key(pq)?,
            classical: A::Classical::decode_encapsulation_key(classical)?,
        })
    }

    /// Serializes to `mlkemPK || tradPK`.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = A::Pq::encode_encapsulation_key(&self.pq);
        bytes.extend_from_slice(&A::Classical::encode_encapsulation_key(&self.classical));

        bytes
    }
}

/// Composite decapsulation (private) key, serialized as `mlkemSeed || tradSK` ([§4.2]). Holds
/// both the ML-KEM seed and the expanded key.
///
/// [§4.2]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-4.2
pub(crate) struct CompositeDecapsulationKey<A: CompositeMlKem> {
    pq_seed: Zeroizing<Vec<u8>>,
    pq: <A::Pq as PostQuantumKem>::DecapsulationKey,
    classical: <A::Classical as ClassicalKem>::DecapsulationKey,
}

impl<A: CompositeMlKem> Clone for CompositeDecapsulationKey<A> {
    fn clone(&self) -> Self {
        Self {
            pq_seed: self.pq_seed.clone(),
            pq: self.pq.clone(),
            classical: self.classical.clone(),
        }
    }
}

impl<A: CompositeMlKem> zeroize::ZeroizeOnDrop for CompositeDecapsulationKey<A> {}

impl<A: CompositeMlKem> CompositeDecapsulationKey<A> {
    /// Parses `mlkemSeed || tradSK`. The classical private key is the remainder; its decoder
    /// checks the length.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, CompositeKemError> {
        let (seed, classical) = split_at_checked(bytes, A::Pq::SEED_LEN)?;

        Ok(Self {
            pq_seed: Zeroizing::new(seed.to_vec()),
            pq: A::Pq::decapsulation_key_from_seed(seed)?,
            classical: A::Classical::decode_decapsulation_key(classical)?,
        })
    }

    /// Serializes to `mlkemSeed || tradSK`.
    pub(crate) fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(self.pq_seed.to_vec());
        bytes.extend_from_slice(&A::Classical::encode_decapsulation_key(&self.classical));

        bytes
    }

    /// Derives the matching encapsulation key.
    pub(crate) fn encapsulation_key(&self) -> CompositeEncapsulationKey<A> {
        CompositeEncapsulationKey {
            pq: A::Pq::encapsulation_key(&self.pq),
            classical: A::Classical::encapsulation_key(&self.classical),
        }
    }
}

/// Composite ML-KEM operations for algorithm `A`.
pub(crate) struct CompositeKem<A: CompositeMlKem>(PhantomData<A>);

impl<A: CompositeMlKem> CompositeKem<A> {
    /// Serialized ciphertext length.
    pub(crate) const CIPHERTEXT_LEN: usize = A::Pq::CIPHERTEXT_LEN + A::Classical::CIPHERTEXT_LEN;

    /// Generates a composite key pair ([§3.1]).
    ///
    /// Both components are generated fresh ([§9.3]).
    ///
    /// [§3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-3.1
    /// [§9.3]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-9.3
    pub(crate) fn make_key_pair()
    -> Result<(CompositeEncapsulationKey<A>, CompositeDecapsulationKey<A>), CompositeKemError> {
        let mut seed = Zeroizing::new(vec![0u8; A::Pq::SEED_LEN]);
        bitwarden_random::rng().fill_bytes(seed.as_mut_slice());

        let pq = A::Pq::decapsulation_key_from_seed(&seed)?;
        let (classical_ek, classical_dk) = A::Classical::make_key_pair();

        let decapsulation_key = CompositeDecapsulationKey {
            pq_seed: seed,
            pq,
            classical: classical_dk,
        };
        let encapsulation_key = CompositeEncapsulationKey {
            pq: A::Pq::encapsulation_key(&decapsulation_key.pq),
            classical: classical_ek,
        };

        Ok((encapsulation_key, decapsulation_key))
    }

    /// Encapsulates to `ek`, returning `mlkemCT || tradCT` and the composite shared secret
    /// ([§3.2]).
    ///
    /// [§3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-3.2
    pub(crate) fn encapsulate(
        ek: &CompositeEncapsulationKey<A>,
    ) -> Result<(Vec<u8>, SharedSecret), CompositeKemError> {
        let (pq_ct, pq_ss) = A::Pq::encapsulate(&ek.pq);
        let (classical_ct, classical_ss) = A::Classical::encapsulate(&ek.classical)?;

        let shared_secret = kem_combiner(
            &pq_ss,
            &classical_ss,
            &classical_ct,
            &A::Classical::encode_encapsulation_key(&ek.classical),
            A::LABEL,
        );

        let mut ciphertext = pq_ct;
        ciphertext.extend_from_slice(&classical_ct);

        Ok((ciphertext, shared_secret))
    }

    /// Recovers the composite shared secret from `mlkemCT || tradCT` ([§3.3]).
    ///
    /// Rederives `tradPK` from the classical private key ([§10.4]).
    ///
    /// [§3.3]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-3.3
    /// [§10.4]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-10.4
    pub(crate) fn decapsulate(
        dk: &CompositeDecapsulationKey<A>,
        ciphertext: &[u8],
    ) -> Result<SharedSecret, CompositeKemError> {
        check_len(ciphertext, Self::CIPHERTEXT_LEN)?;
        let (pq_ct, classical_ct) = split_at_checked(ciphertext, A::Pq::CIPHERTEXT_LEN)?;

        let pq_ss = A::Pq::decapsulate(&dk.pq, pq_ct)?;
        let classical_ss = A::Classical::decapsulate(&dk.classical, classical_ct)?;

        let classical_pk = A::Classical::encapsulation_key(&dk.classical);

        Ok(kem_combiner(
            &pq_ss,
            &classical_ss,
            classical_ct,
            &A::Classical::encode_encapsulation_key(&classical_pk),
            A::LABEL,
        ))
    }
}
