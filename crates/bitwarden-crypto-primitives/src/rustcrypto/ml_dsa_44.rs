use ml_dsa::{
    B32, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, Signature,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
    signature::Verifier,
};
use zeroize::Zeroizing;

use super::random::fill_bytes;
use crate::{Error, ml_dsa_44::SEED_LEN, random::SystemRng};

/// Seed and expanded key. The seed is kept because it is the serialized form.
#[derive(Clone)]
pub(crate) struct SigningKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    key: Box<ExpandedSigningKey<MlDsa44>>,
}

// Both fields wipe themselves on drop.
impl zeroize::ZeroizeOnDrop for SigningKey {}
const _: fn() = || {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ExpandedSigningKey<MlDsa44>>();
};

impl SigningKey {
    pub(crate) fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        fill_bytes(seed.as_mut_slice());
        Self::from_seed(&seed)
    }

    pub(crate) fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        // Fill the array in place so no unzeroized copy of the seed is left on the stack.
        let mut b32 = Zeroizing::new(B32::default());
        b32.copy_from_slice(seed);
        Self {
            seed: Zeroizing::new(*seed),
            key: Box::new(ExpandedSigningKey::<MlDsa44>::from_seed(&b32)),
        }
    }

    /// Parses a seed-only `PrivateKeyInfo`. <https://www.rfc-editor.org/rfc/rfc9881#section-6>
    pub(crate) fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        let parsed =
            ml_dsa::SigningKey::<MlDsa44>::from_pkcs8_der(der).map_err(|_| Error::InvalidKey)?;
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(parsed.as_seed());
        Ok(Self {
            seed,
            key: Box::new(parsed.expanded_key().clone()),
        })
    }

    /// Serializes as a seed-only `PrivateKeyInfo`. Expands the seed again, since the encoder
    /// lives on `ml_dsa::SigningKey`.
    pub(crate) fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut b32 = Zeroizing::new(B32::default());
        b32.copy_from_slice(self.seed.as_slice());
        let doc = ml_dsa::SigningKey::<MlDsa44>::from_seed(&b32)
            .to_pkcs8_der()
            .map_err(|_| Error::InvalidKey)?;
        Ok(Zeroizing::new(doc.as_bytes().to_vec()))
    }

    pub(crate) fn seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        self.seed.clone()
    }

    pub(crate) fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(Box::new(self.key.verifying_key()))
    }

    /// Hedged signing with an empty context.
    pub(crate) fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.key
            .sign_randomized(msg, &[], &mut SystemRng)
            .expect("Empty ML-DSA context must be accepted")
            .encode()
            .to_vec()
    }
}

#[derive(Clone)]
pub(crate) struct VerifyingKey(Box<ml_dsa::VerifyingKey<MlDsa44>>);

/// Public data: compare encodings.
impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.encode() == other.0.encode()
    }
}

impl Eq for VerifyingKey {}

impl VerifyingKey {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let encoded =
            EncodedVerifyingKey::<MlDsa44>::try_from(bytes).map_err(|_| Error::InvalidKey)?;
        Ok(Self(Box::new(ml_dsa::VerifyingKey::<MlDsa44>::decode(
            &encoded,
        ))))
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        self.0.encode().to_vec()
    }

    pub(crate) fn to_spki_der(&self) -> Result<Vec<u8>, Error> {
        let doc = self.0.to_public_key_der().map_err(|_| Error::InvalidKey)?;
        Ok(doc.into_vec())
    }

    pub(crate) fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let sig = Signature::<MlDsa44>::try_from(sig).map_err(|_| Error::InvalidSignature)?;
        self.0
            .verify(msg, &sig)
            .map_err(|_| Error::InvalidSignature)
    }
}
