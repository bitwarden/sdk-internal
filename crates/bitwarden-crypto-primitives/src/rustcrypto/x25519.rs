use curve25519_dalek::MontgomeryPoint;
use zeroize::Zeroizing;

use super::random::fill_bytes;
use crate::x25519::KEY_LEN;

#[derive(Clone)]
pub(crate) struct SecretKey(Zeroizing<[u8; KEY_LEN]>);

impl zeroize::ZeroizeOnDrop for SecretKey {}

impl SecretKey {
    pub(crate) fn generate() -> Self {
        let mut scalar = Zeroizing::new([0u8; KEY_LEN]);
        fill_bytes(scalar.as_mut_slice());

        Self(scalar)
    }

    pub(crate) fn from_bytes(scalar: &[u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(*scalar))
    }

    pub(crate) fn to_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.0.clone()
    }

    pub(crate) fn public_key(&self) -> PublicKey {
        PublicKey(MontgomeryPoint::mul_base_clamped(*self.0))
    }

    pub(crate) fn diffie_hellman(&self, peer: &PublicKey) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(peer.0.mul_clamped(*self.0).0)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PublicKey(MontgomeryPoint);

impl PublicKey {
    pub(crate) fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self(MontgomeryPoint(*bytes))
    }

    pub(crate) fn to_bytes(&self) -> [u8; KEY_LEN] {
        self.0.0
    }
}
