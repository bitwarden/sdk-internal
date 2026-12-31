//! NIST P-521 keys, ECDH, and ECDSA signatures with SHA-512 (FIPS 186-5, COSE `ES512`).

nist_curve_module!(p521, 66);

/// P-521 ECDSA signing key. Zeroized on drop.
#[derive(Clone)]
pub struct SigningKey(backend::p521::SigningKey);

impl zeroize::ZeroizeOnDrop for SigningKey where backend::p521::SigningKey: zeroize::ZeroizeOnDrop {}

impl SigningKey {
    /// Generates a fresh key.
    pub fn generate() -> Self {
        Self(backend::p521::SigningKey::generate())
    }

    /// Builds a key from a big-endian scalar.
    pub fn from_bytes(scalar: &[u8; SCALAR_LEN]) -> Result<Self, Error> {
        backend::p521::SigningKey::from_bytes(scalar).map(Self)
    }

    /// Returns the big-endian scalar.
    pub fn to_bytes(&self) -> Zeroizing<[u8; SCALAR_LEN]> {
        self.0.to_bytes()
    }

    /// Parses a PKCS#8 `PrivateKeyInfo`.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        backend::p521::SigningKey::from_pkcs8_der(der).map(Self)
    }

    /// Serializes as PKCS#8 `PrivateKeyInfo`.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0.to_pkcs8_der()
    }

    /// Returns the matching verifying key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    /// Hashes `msg` with SHA-512 and signs it (deterministic, RFC 6979). Returns the ASN.1 DER
    /// encoded signature.
    pub fn sign_der(&self, msg: &[u8]) -> Vec<u8> {
        self.0.sign_der(msg)
    }
}

/// P-521 ECDSA verifying key.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey(backend::p521::VerifyingKey);

impl VerifyingKey {
    /// Parses a SEC1 point (compressed or uncompressed).
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self, Error> {
        backend::p521::VerifyingKey::from_sec1_bytes(bytes).map(Self)
    }

    /// Returns the uncompressed SEC1 encoding.
    pub fn to_sec1_uncompressed(&self) -> [u8; SEC1_UNCOMPRESSED_LEN] {
        self.0.to_sec1_uncompressed()
    }

    /// Serializes as an X.509 `SubjectPublicKeyInfo`.
    pub fn to_spki_der(&self) -> Result<Vec<u8>, Error> {
        self.0.to_spki_der()
    }

    /// Verifies the ASN.1 DER encoded signature `sig` over the SHA-512 hash of `msg`.
    pub fn verify_der(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.0.verify_der(msg, sig)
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
        let sec1 = key.to_sec1_der().expect("encodes");
        let point = key.public_key().to_sec1_uncompressed();

        let from_pkcs8 = SecretKey::from_pkcs8_der(&pkcs8).expect("parses");
        let from_sec1 = SecretKey::from_sec1_der(&sec1).expect("parses");
        let from_point = PublicKey::from_sec1_bytes(&point).expect("valid");

        assert_eq!(*from_pkcs8.to_bytes(), *key.to_bytes());
        assert_eq!(*from_sec1.to_bytes(), *key.to_bytes());
        assert!(from_point == key.public_key());
    }

    /// Zero is not a valid scalar, and neither is the group order `n`.
    #[test]
    fn rejects_out_of_range_scalars() {
        const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000\
            0000000000000000000000000000000000000000000000000000000000000000\
            0000";
        /// Group order `n` (SEC 2 §2.6.1).
        const ORDER: &str = "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
            fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138\
            6409";

        let zero = SecretKey::from_bytes(&array(ZERO));
        let order = SecretKey::from_bytes(&array(ORDER));

        assert_eq!(zero.err(), Some(Error::InvalidKey));
        assert_eq!(order.err(), Some(Error::InvalidKey));
    }

    /// Scalar 1 yields the generator `G` (SEC 2 §2.6.1); `n - 1` is the largest valid
    /// scalar.
    #[test]
    fn known_answers_scalar_bounds() {
        const ONE: &str = "0000000000000000000000000000000000000000000000000000000000000000\
            0000000000000000000000000000000000000000000000000000000000000000\
            0001";
        /// Generator `G`, SEC1 uncompressed.
        const GENERATOR: &str = "0400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b\
            4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2\
            e5bd66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd\
            17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94\
            769fd16650";
        /// `n - 1`, the largest valid scalar.
        const ORDER_MINUS_1: &str = "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
            fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138\
            6408";

        let one = SecretKey::from_bytes(&array(ONE)).expect("valid");
        let order_minus_1 = SecretKey::from_bytes(&array(ORDER_MINUS_1));

        assert_eq!(
            hex::encode(one.public_key().to_sec1_uncompressed()),
            GENERATOR
        );
        assert!(order_minus_1.is_ok());
    }

    /// Public key, encodings both ways, and shared secret for two fixed scalars, their top byte cut
    /// to the 9 bits a P-521 scalar has.
    #[test]
    fn known_answers_fixed_scalars() {
        const SCALAR_A: &str = "0142424242424242424242424242424242424242424242424242424242424242\
            4242424242424242424242424242424242424242424242424242424242424242\
            4242";
        const SCALAR_B: &str = "0124242424242424242424242424242424242424242424242424242424242424\
            2424242424242424242424242424242424242424242424242424242424242424\
            2424";
        const PUBLIC_A: &str = "04001d3724a97860957f24458b53bc1dbd9dd959312661e79e20e83fec4dc1c0\
            8fe6efa04c95f08e338818eba605e0ec27ca4f5970c7795c3e1983237cc6f911\
            f157a000ae5898668cca732967a322677db89b64e91b52957e5bf5ee93c8fbd6\
            58d15a17b34828b708997da74aca9126a9483990fa8b7ca670e0d7fe9c536a65\
            94d3fa5dfc";
        const PKCS8_A: &str = "3081ee020100301006072a8648ce3d020106052b810400230481d63081d30201\
            0104420142424242424242424242424242424242424242424242424242424242\
            4242424242424242424242424242424242424242424242424242424242424242\
            4242424242a181890381860004001d3724a97860957f24458b53bc1dbd9dd959\
            312661e79e20e83fec4dc1c08fe6efa04c95f08e338818eba605e0ec27ca4f59\
            70c7795c3e1983237cc6f911f157a000ae5898668cca732967a322677db89b64\
            e91b52957e5bf5ee93c8fbd658d15a17b34828b708997da74aca9126a9483990\
            fa8b7ca670e0d7fe9c536a6594d3fa5dfc";
        const SEC1_A: &str = "3050020101044201424242424242424242424242424242424242424242424242\
            4242424242424242424242424242424242424242424242424242424242424242\
            424242424242424242a00706052b81040023";
        const SHARED_SECRET: &str = "00e5f27c000a5f702d4842a90ba694f722c65f41808d46cc25b86fb2ac47388c\
            44cb1ba9cf035413e913dd5cf103eece4963aaf80b09e709f9a52a23ee70d114\
            c4ee";

        let a = SecretKey::from_bytes(&array(SCALAR_A)).expect("valid");
        let b = SecretKey::from_bytes(&array(SCALAR_B)).expect("valid");

        let public_a = hex::encode(a.public_key().to_sec1_uncompressed());
        let pkcs8_a = hex::encode(a.to_pkcs8_der().expect("encodes").as_slice());
        let sec1_a = hex::encode(a.to_sec1_der().expect("encodes").as_slice());
        let shared_secret = hex::encode(a.diffie_hellman(&b.public_key()).as_slice());

        let from_pkcs8 = SecretKey::from_pkcs8_der(&bytes(PKCS8_A)).expect("parses");
        let from_sec1 = SecretKey::from_sec1_der(&bytes(SEC1_A)).expect("parses");

        assert_eq!(public_a, PUBLIC_A);
        assert_eq!(pkcs8_a, PKCS8_A);
        assert_eq!(sec1_a, SEC1_A);
        assert_eq!(shared_secret, SHARED_SECRET);
        assert_eq!(*from_pkcs8.to_bytes(), array(SCALAR_A));
        assert_eq!(*from_sec1.to_bytes(), array(SCALAR_A));
    }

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
    fn signing_key_encodings_roundtrip() {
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

    #[test]
    fn rejects_p384_pkcs8() {
        let p384 = crate::p384::SigningKey::generate()
            .to_pkcs8_der()
            .expect("encodes");
        assert_eq!(
            SigningKey::from_pkcs8_der(&p384).err(),
            Some(Error::InvalidKey)
        );
    }

    /// Scalar 1 yields the generator `G`; `n - 1` is the largest valid scalar; `n` is rejected.
    #[test]
    fn signing_key_scalar_bounds() {
        const ONE: &str = "0000000000000000000000000000000000000000000000000000000000000000\
            0000000000000000000000000000000000000000000000000000000000000000\
            0001";
        const ORDER_MINUS_1: &str = "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
            fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138\
            6408";
        const ORDER: &str = "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
            fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138\
            6409";

        assert_eq!(
            hex::encode(
                SigningKey::from_bytes(&array(ONE))
                    .expect("valid")
                    .verifying_key()
                    .to_sec1_uncompressed()
            ),
            "04\
            00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d\
            3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5\
            bd66\
            011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e\
            662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd1\
            6650"
        );

        assert!(SigningKey::from_bytes(&array(ORDER_MINUS_1)).is_ok());
        assert_eq!(
            SigningKey::from_bytes(&array(ORDER)).err(),
            Some(Error::InvalidKey)
        );
    }

    /// RFC 6979 §A.2.7, P-521 with SHA-512, message "sample".
    #[test]
    fn known_answer_rfc6979() {
        const PRIVATE: &str = "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75\
            caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b8\
            3538";
        const PUBLIC: &str = "04\
            01894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5bcd\
            371123d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f50\
            23a4\
            00493101c962cd4d2fddf782285e64584139c2f91b47f87ff82354d6630f746a\
            28a0db25741b5b34a828008b22acc23f924faafbd4d33f81ea66956dfeaa2bfd\
            fcf5";
        // SEQUENCE { INTEGER r, INTEGER s }. `r` needs a leading zero byte for the sign bit, `s`
        // fits in 65 bytes.
        const SIGNATURE: &str = "308187\
            024200\
            c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f17\
            4e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e377\
            fa\
            0241\
            617cce7cf5064806c467f678d3b4080d6f1cc50af26ca209417308281b68af28\
            2623eaa63e5b5c0723d8b8c37ff0777b1a20f8ccb1dccc43997f1ee0e44da4a6\
            7a";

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
