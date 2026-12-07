//! NIST P-384 ECDSA signatures with SHA-384 (FIPS 186-5, COSE `ES384`).

use zeroize::Zeroizing;

use crate::{Error, backend};

/// Secret scalar length in bytes.
pub const SCALAR_LEN: usize = 48;
/// Uncompressed SEC1 point length in bytes (`0x04 || x || y`).
pub const SEC1_UNCOMPRESSED_LEN: usize = 97;

/// P-384 ECDSA signing key. Zeroized on drop.
#[derive(Clone)]
pub struct SigningKey(backend::p384::SigningKey);

impl zeroize::ZeroizeOnDrop for SigningKey where backend::p384::SigningKey: zeroize::ZeroizeOnDrop {}

impl SigningKey {
    /// Generates a fresh key.
    pub fn generate() -> Self {
        Self(backend::p384::SigningKey::generate())
    }

    /// Builds a key from a big-endian scalar.
    pub fn from_bytes(scalar: &[u8; SCALAR_LEN]) -> Result<Self, Error> {
        backend::p384::SigningKey::from_bytes(scalar).map(Self)
    }

    /// Returns the big-endian scalar.
    pub fn to_bytes(&self) -> Zeroizing<[u8; SCALAR_LEN]> {
        self.0.to_bytes()
    }

    /// Parses a PKCS#8 `PrivateKeyInfo`.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        backend::p384::SigningKey::from_pkcs8_der(der).map(Self)
    }

    /// Serializes as PKCS#8 `PrivateKeyInfo`.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0.to_pkcs8_der()
    }

    /// Returns the matching verifying key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    /// Hashes `msg` with SHA-384 and signs it (deterministic, RFC 6979). Returns the ASN.1 DER
    /// encoded signature.
    pub fn sign_der(&self, msg: &[u8]) -> Vec<u8> {
        self.0.sign_der(msg)
    }
}

/// P-384 ECDSA verifying key.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey(backend::p384::VerifyingKey);

impl VerifyingKey {
    /// Parses a SEC1 point (compressed or uncompressed).
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self, Error> {
        backend::p384::VerifyingKey::from_sec1_bytes(bytes).map(Self)
    }

    /// Returns the uncompressed SEC1 encoding.
    pub fn to_sec1_uncompressed(&self) -> [u8; SEC1_UNCOMPRESSED_LEN] {
        self.0.to_sec1_uncompressed()
    }

    /// Serializes as an X.509 `SubjectPublicKeyInfo`.
    pub fn to_spki_der(&self) -> Result<Vec<u8>, Error> {
        self.0.to_spki_der()
    }

    /// Verifies the ASN.1 DER encoded signature `sig` over the SHA-384 hash of `msg`.
    pub fn verify_der(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.0.verify_der(msg, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{array, bytes};

    #[test]
    fn sign_and_verify() {
        let key = SigningKey::generate();
        let sig = key.sign_der(b"message");

        assert!(key.verifying_key().verify_der(b"message", &sig).is_ok());
        assert_eq!(
            key.verifying_key().verify_der(b"other", &sig).err(),
            Some(Error::InvalidSignature)
        );
        assert_eq!(
            SigningKey::generate()
                .verifying_key()
                .verify_der(b"message", &sig)
                .err(),
            Some(Error::InvalidSignature)
        );
        assert_eq!(
            key.verifying_key().verify_der(b"message", b"not der").err(),
            Some(Error::InvalidSignature)
        );
    }

    #[test]
    fn encodings_roundtrip() {
        let key = SigningKey::generate();

        let der = key.to_pkcs8_der().expect("encodes");
        let parsed = SigningKey::from_pkcs8_der(&der).expect("parses");
        assert_eq!(*parsed.to_bytes(), *key.to_bytes());
        assert!(
            SigningKey::from_bytes(&key.to_bytes())
                .expect("valid")
                .verifying_key()
                == key.verifying_key()
        );

        let sec1 = key.verifying_key().to_sec1_uncompressed();
        assert!(VerifyingKey::from_sec1_bytes(&sec1).expect("valid") == key.verifying_key());

        assert_eq!(
            SigningKey::from_bytes(&[0; SCALAR_LEN]).err(),
            Some(Error::InvalidKey)
        );
        assert_eq!(
            VerifyingKey::from_sec1_bytes(&[4; SEC1_UNCOMPRESSED_LEN]).err(),
            Some(Error::InvalidKey)
        );
    }

    #[test]
    fn rejects_p256_pkcs8() {
        let p256 = crate::p256::SecretKey::generate()
            .to_pkcs8_der()
            .expect("encodes");
        assert_eq!(
            SigningKey::from_pkcs8_der(&p256).err(),
            Some(Error::InvalidKey)
        );
    }

    /// P-384 group order `n` (SEC 2 §2.5.1).
    const ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffff\
        c7634d81f4372ddf581a0db248b0a77aecec196accc52973";

    /// Scalar 1 yields the generator `G`; `n - 1` is the largest valid scalar; `n` is rejected.
    #[test]
    fn known_answers_scalar_bounds() {
        const ONE: &str = "000000000000000000000000000000000000000000000000\
            000000000000000000000000000000000000000000000001";
        const ORDER_MINUS_1: &str = "ffffffffffffffffffffffffffffffffffffffffffffffff\
            c7634d81f4372ddf581a0db248b0a77aecec196accc52972";

        assert_eq!(
            hex::encode(
                SigningKey::from_bytes(&array(ONE))
                    .expect("valid")
                    .verifying_key()
                    .to_sec1_uncompressed()
            ),
            "04\
            aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38\
            5502f25dbf55296c3a545e3872760ab7\
            3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0\
            0a60b1ce1d7e819d7a431d7c90ea0e5f"
        );

        assert!(SigningKey::from_bytes(&array(ORDER_MINUS_1)).is_ok());
        assert_eq!(
            SigningKey::from_bytes(&array(ORDER)).err(),
            Some(Error::InvalidKey)
        );
    }

    /// RFC 6979 §A.2.6, P-384 with SHA-384, message "sample".
    #[test]
    fn known_answer_rfc6979() {
        const PRIVATE: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba\
            9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5";
        const PUBLIC: &str = "04\
            ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64\
            def8f0ea9055866064a254515480bc13\
            8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1\
            288b231c3ae0d4fe7344fd2533264720";
        // SEQUENCE { INTEGER r, INTEGER s }, both with a leading zero byte for the sign bit.
        const SIGNATURE: &str = "3066\
            023100\
            94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c\
            81a648152e44acf96e36dd1e80fabe46\
            023100\
            99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f\
            a329c145786e679e7b82c71a38628ac8";

        let key = SigningKey::from_bytes(&array(PRIVATE)).expect("valid");
        assert_eq!(
            hex::encode(key.verifying_key().to_sec1_uncompressed()),
            PUBLIC
        );

        let sig = key.sign_der(b"sample");
        assert_eq!(hex::encode(&sig), SIGNATURE);

        let verifying_key = VerifyingKey::from_sec1_bytes(&bytes(PUBLIC)).expect("valid");
        assert!(verifying_key.verify_der(b"sample", &sig).is_ok());
    }
}
