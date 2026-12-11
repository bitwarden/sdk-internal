//! NIST P-256 keys and ECDH.

use zeroize::Zeroizing;

use crate::{Error, backend};

/// Secret scalar length in bytes.
pub const SCALAR_LEN: usize = 32;
/// Uncompressed SEC1 point length in bytes (`0x04 || x || y`).
pub const SEC1_UNCOMPRESSED_LEN: usize = 65;

/// P-256 secret scalar.
#[derive(Clone)]
pub struct SecretKey(backend::p256::SecretKey);

impl zeroize::ZeroizeOnDrop for SecretKey where backend::p256::SecretKey: zeroize::ZeroizeOnDrop {}

impl SecretKey {
    /// Generates a fresh key.
    pub fn generate() -> Self {
        Self(backend::p256::SecretKey::generate())
    }

    /// Builds a key from a big-endian scalar.
    pub fn from_bytes(scalar: &[u8; SCALAR_LEN]) -> Result<Self, Error> {
        backend::p256::SecretKey::from_bytes(scalar).map(Self)
    }

    /// Returns the big-endian scalar.
    pub fn to_bytes(&self) -> Zeroizing<[u8; SCALAR_LEN]> {
        self.0.to_bytes()
    }

    /// Parses a PKCS#8 `PrivateKeyInfo`.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        backend::p256::SecretKey::from_pkcs8_der(der).map(Self)
    }

    /// Serializes as PKCS#8 `PrivateKeyInfo`.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0.to_pkcs8_der()
    }

    /// Returns the matching public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.public_key())
    }

    /// ECDH with `peer`. Returns the shared point's x-coordinate.
    pub fn diffie_hellman(&self, peer: &PublicKey) -> Zeroizing<[u8; SCALAR_LEN]> {
        self.0.diffie_hellman(&peer.0)
    }
}

/// P-256 public point.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(backend::p256::PublicKey);

impl PublicKey {
    /// Parses a SEC1 point (compressed or uncompressed).
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self, Error> {
        backend::p256::PublicKey::from_sec1_bytes(bytes).map(Self)
    }

    /// Returns the uncompressed SEC1 encoding.
    pub fn to_sec1_uncompressed(&self) -> [u8; SEC1_UNCOMPRESSED_LEN] {
        self.0.to_sec1_uncompressed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{array, bytes};

    #[test]
    fn ecdh_works_in_both_directions() {
        let a = SecretKey::generate();
        let b = SecretKey::generate();

        let secret_ab = a.diffie_hellman(&b.public_key());
        let secret_ba = b.diffie_hellman(&a.public_key());

        assert_eq!(*secret_ab, *secret_ba);
    }

    #[test]
    fn encodings_roundtrip() {
        let key = SecretKey::generate();
        let pkcs8 = key.to_pkcs8_der().expect("encodes");
        let point = key.public_key().to_sec1_uncompressed();

        let from_pkcs8 = SecretKey::from_pkcs8_der(&pkcs8).expect("parses");
        let from_bytes = SecretKey::from_bytes(&key.to_bytes()).expect("valid");
        let from_point = PublicKey::from_sec1_bytes(&point).expect("valid");

        assert_eq!(*from_pkcs8.to_bytes(), *key.to_bytes());
        assert!(from_bytes.public_key() == key.public_key());
        assert!(from_point == key.public_key());
    }

    /// Zero is not a valid scalar, and neither is the group order `n`.
    #[test]
    fn rejects_out_of_range_scalars() {
        const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
        /// Group order `n` (SEC 2 §2.4.2).
        const ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

        let zero = SecretKey::from_bytes(&array(ZERO));
        let order = SecretKey::from_bytes(&array(ORDER));

        assert_eq!(zero.err(), Some(Error::InvalidKey));
        assert_eq!(order.err(), Some(Error::InvalidKey));
    }

    #[test]
    fn rejects_off_curve_point() {
        const OFF_CURVE: &str = "0404040404040404040404040404040404040404040404040404040404040404\
            0404040404040404040404040404040404040404040404040404040404040404\
            04";

        let point = PublicKey::from_sec1_bytes(&bytes(OFF_CURVE));

        assert_eq!(point.err(), Some(Error::InvalidKey));
    }

    /// Scalar 1 yields the generator `G` (SEC 2 §2.4.2); `n - 1` is the largest valid
    /// scalar.
    #[test]
    fn known_answers_scalar_bounds() {
        const ONE: &str = "0000000000000000000000000000000000000000000000000000000000000001";
        /// Generator `G`, SEC1 uncompressed.
        const GENERATOR: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2\
            964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51\
            f5";
        /// `n - 1`, the largest valid scalar.
        const ORDER_MINUS_1: &str =
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550";

        let one = SecretKey::from_bytes(&array(ONE)).expect("valid");
        let order_minus_1 = SecretKey::from_bytes(&array(ORDER_MINUS_1));

        assert_eq!(
            hex::encode(one.public_key().to_sec1_uncompressed()),
            GENERATOR
        );
        assert!(order_minus_1.is_ok());
    }

    /// Public key, encodings both ways, and shared secret for two fixed scalars.
    #[test]
    fn known_answers_fixed_scalars() {
        const SCALAR_A: &str = "4242424242424242424242424242424242424242424242424242424242424242";
        const SCALAR_B: &str = "2424242424242424242424242424242424242424242424242424242424242424";
        const PUBLIC_A: &str = "043ad3861a95621392516bb593ef05583ed2e5866f5cb6260a3017237fd89b90\
            afd0961c7e37075a6791a39c61f56295b02b6d26567b615e60aa41ee1c8e8338\
            8d";
        const PKCS8_A: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02\
            0101042042424242424242424242424242424242424242424242424242424242\
            42424242a144034200043ad3861a95621392516bb593ef05583ed2e5866f5cb6\
            260a3017237fd89b90afd0961c7e37075a6791a39c61f56295b02b6d26567b61\
            5e60aa41ee1c8e83388d";
        const SHARED_SECRET: &str =
            "e349cf6859d17371eaad97b5605b346539b69cef845378beaab8c3e54b0d12c7";

        let a = SecretKey::from_bytes(&array(SCALAR_A)).expect("valid");
        let b = SecretKey::from_bytes(&array(SCALAR_B)).expect("valid");

        let public_a = hex::encode(a.public_key().to_sec1_uncompressed());
        let pkcs8_a = hex::encode(a.to_pkcs8_der().expect("encodes").as_slice());
        let shared_secret = hex::encode(a.diffie_hellman(&b.public_key()).as_slice());

        let from_pkcs8 = SecretKey::from_pkcs8_der(&bytes(PKCS8_A)).expect("parses");

        assert_eq!(public_a, PUBLIC_A);
        assert_eq!(pkcs8_a, PKCS8_A);
        assert_eq!(shared_secret, SHARED_SECRET);
        assert_eq!(*from_pkcs8.to_bytes(), array(SCALAR_A));
    }
}
