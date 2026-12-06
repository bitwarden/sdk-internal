//! X25519 Diffie-Hellman (RFC 7748).
//!
//! Every 32-byte string is a valid scalar and a valid public key: scalars are clamped on use and
//! `X25519` is defined for all u-coordinates, so neither constructor can fail. The output of
//! [`SecretKey::diffie_hellman`] is all-zero for a low-order peer key, which callers that need a
//! contributory exchange must reject themselves.

use zeroize::Zeroizing;

use crate::backend;

/// Scalar, public key, and Diffie-Hellman output length in bytes.
pub const KEY_LEN: usize = 32;

/// X25519 secret scalar, before clamping. Zeroized on drop.
#[derive(Clone)]
pub struct SecretKey(backend::x25519::SecretKey);

impl zeroize::ZeroizeOnDrop for SecretKey where backend::x25519::SecretKey: zeroize::ZeroizeOnDrop {}

impl SecretKey {
    /// Generates a fresh key.
    pub fn generate() -> Self {
        Self(backend::x25519::SecretKey::generate())
    }

    /// Builds a key from a raw scalar (RFC 7748 §5).
    pub fn from_bytes(scalar: &[u8; KEY_LEN]) -> Self {
        Self(backend::x25519::SecretKey::from_bytes(scalar))
    }

    /// Returns the raw scalar.
    pub fn to_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.0.to_bytes()
    }

    /// Returns the matching public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.public_key())
    }

    /// X25519 with `peer`. Returns `K`, the shared u-coordinate (RFC 7748 §6.1).
    pub fn diffie_hellman(&self, peer: &PublicKey) -> Zeroizing<[u8; KEY_LEN]> {
        self.0.diffie_hellman(&peer.0)
    }
}

/// X25519 public key: a u-coordinate.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(backend::x25519::PublicKey);

impl PublicKey {
    /// Builds a public key from its raw encoding (RFC 7748 §5).
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self(backend::x25519::PublicKey::from_bytes(bytes))
    }

    /// Returns the raw encoding.
    pub fn to_bytes(&self) -> [u8; KEY_LEN] {
        self.0.to_bytes()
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

        assert_eq!(
            *SecretKey::from_bytes(&key.to_bytes()).to_bytes(),
            *key.to_bytes()
        );

        let public = key.public_key().to_bytes();
        assert!(PublicKey::from_bytes(&public) == key.public_key());
    }

    /// RFC 7748 §6.1: Alice's and Bob's keys, their public keys, and the shared secret.
    #[test]
    fn known_answer_rfc7748() {
        const ALICE_SECRET: &str =
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
        const ALICE_PUBLIC: &str =
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        const BOB_SECRET: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
        const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
        const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

        let alice = SecretKey::from_bytes(&array(ALICE_SECRET));
        let bob = SecretKey::from_bytes(&array(BOB_SECRET));

        assert_eq!(hex::encode(alice.public_key().to_bytes()), ALICE_PUBLIC);
        assert_eq!(hex::encode(bob.public_key().to_bytes()), BOB_PUBLIC);
        assert_eq!(
            hex::encode(alice.diffie_hellman(&bob.public_key()).as_slice()),
            SHARED
        );
        assert_eq!(
            hex::encode(bob.diffie_hellman(&alice.public_key()).as_slice()),
            SHARED
        );
    }
}
