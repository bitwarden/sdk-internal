use p384::{
    ecdsa::signature::{Signer, Verifier},
    elliptic_curve::Generate,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
};
use zeroize::Zeroizing;

use crate::{
    Error,
    p384::{SCALAR_LEN, SEC1_UNCOMPRESSED_LEN},
    random::SystemRng,
};

#[derive(Clone)]
pub(crate) struct SigningKey(p384::ecdsa::SigningKey);

// The wrapped key wipes itself on drop.
impl zeroize::ZeroizeOnDrop for SigningKey {}
const _: fn() = || {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<p384::ecdsa::SigningKey>();
};

impl SigningKey {
    pub(crate) fn generate() -> Self {
        Self(p384::SecretKey::generate_from_rng(&mut SystemRng).into())
    }

    pub(crate) fn from_bytes(scalar: &[u8; SCALAR_LEN]) -> Result<Self, Error> {
        p384::ecdsa::SigningKey::from_slice(scalar)
            .map(Self)
            .map_err(|_| Error::InvalidKey)
    }

    pub(crate) fn to_bytes(&self) -> Zeroizing<[u8; SCALAR_LEN]> {
        Zeroizing::new(self.0.to_bytes().into())
    }

    pub(crate) fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        p384::SecretKey::from_pkcs8_der(der)
            .map(|key| Self(key.into()))
            .map_err(|_| Error::InvalidKey)
    }

    pub(crate) fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let doc = p384::SecretKey::from(&self.0)
            .to_pkcs8_der()
            .map_err(|_| Error::InvalidKey)?;
        Ok(Zeroizing::new(doc.as_bytes().to_vec()))
    }

    pub(crate) fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(*self.0.verifying_key())
    }

    pub(crate) fn sign_der(&self, msg: &[u8]) -> Vec<u8> {
        let signature: p384::ecdsa::Signature = self.0.sign(msg);
        signature.to_der().as_bytes().to_vec()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct VerifyingKey(p384::ecdsa::VerifyingKey);

impl VerifyingKey {
    pub(crate) fn from_sec1_bytes(bytes: &[u8]) -> Result<Self, Error> {
        p384::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidKey)
    }

    pub(crate) fn to_sec1_uncompressed(&self) -> [u8; SEC1_UNCOMPRESSED_LEN] {
        self.0
            .to_sec1_point(false)
            .as_bytes()
            .try_into()
            .expect("uncompressed P-384 point is 97 bytes")
    }

    pub(crate) fn to_spki_der(&self) -> Result<Vec<u8>, Error> {
        self.0
            .to_public_key_der()
            .map(|doc| doc.as_bytes().to_vec())
            .map_err(|_| Error::InvalidKey)
    }

    pub(crate) fn verify_der(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let sig = p384::ecdsa::Signature::from_der(sig).map_err(|_| Error::InvalidSignature)?;
        self.0
            .verify(msg, &sig)
            .map_err(|_| Error::InvalidSignature)
    }
}
