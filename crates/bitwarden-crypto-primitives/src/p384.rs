//! NIST P-384 keys and ECDH.

nist_curve_module!(p384, 48);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{array, bytes};

    const ZERO_SCALAR: &str = "0000000000000000000000000000000000000000000000000000000000000000\
        00000000000000000000000000000000";

    /// P-384 group order `n` (SEC 2 §2.5.1).
    const ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
        581a0db248b0a77aecec196accc52973";

    #[test]
    fn ecdh_works_in_both_directions() {
        let (a, b) = (SecretKey::generate(), SecretKey::generate());
        assert_eq!(
            *a.diffie_hellman(&b.public_key()),
            *b.diffie_hellman(&a.public_key())
        );
    }

    #[test]
    fn encodings_roundtrip() {
        let key = SecretKey::generate();

        let pkcs8 = key.to_pkcs8_der().expect("encodes");
        assert_eq!(
            *SecretKey::from_pkcs8_der(&pkcs8)
                .expect("parses")
                .to_bytes(),
            *key.to_bytes()
        );

        let sec1 = key.to_sec1_der().expect("encodes");
        assert_eq!(
            *SecretKey::from_sec1_der(&sec1).expect("parses").to_bytes(),
            *key.to_bytes()
        );

        let point = key.public_key().to_sec1_uncompressed();
        assert!(PublicKey::from_sec1_bytes(&point).expect("valid") == key.public_key());
    }

    /// Zero is not a valid scalar, and neither is the group order `n`.
    #[test]
    fn rejects_out_of_range_scalars() {
        assert_eq!(
            SecretKey::from_bytes(&array(ZERO_SCALAR)).err(),
            Some(Error::InvalidKey)
        );
        assert_eq!(
            SecretKey::from_bytes(&array(ORDER)).err(),
            Some(Error::InvalidKey)
        );
    }

    /// Scalar 1 yields the generator `G` (SEC 2 §2.5.1); `n - 1` is the largest valid
    /// scalar.
    #[test]
    fn known_answers_scalar_bounds() {
        let one = {
            let mut scalar = [0; SCALAR_LEN];
            scalar[SCALAR_LEN - 1] = 1;
            scalar
        };

        assert_eq!(
            hex::encode(
                SecretKey::from_bytes(&one)
                    .expect("valid")
                    .public_key()
                    .to_sec1_uncompressed()
            ),
            "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a\
            385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc\
            29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e\
            5f"
        );

        /// `n - 1`, the largest valid scalar.
        const ORDER_MINUS_1: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
            581a0db248b0a77aecec196accc52972";
        assert!(SecretKey::from_bytes(&array(ORDER_MINUS_1)).is_ok());
    }

    /// Public key, encodings both ways, and shared secret for two fixed scalars.
    #[test]
    fn known_answers_fixed_scalars() {
        const SCALAR_A: &str = "4242424242424242424242424242424242424242424242424242424242424242\
            42424242424242424242424242424242";
        const SCALAR_B: &str = "2424242424242424242424242424242424242424242424242424242424242424\
            24242424242424242424242424242424";

        const PKCS8_A: &str = "3081b6020100301006072a8648ce3d020106052b8104002204819e30819b0201\
            0104304242424242424242424242424242424242424242424242424242424242\
            42424242424242424242424242424242424242a1640362000472ccde33753762\
            245e015da92e48fa028495522dc42356c7e3df51dcf56a5e19de742acd3a19f7\
            9af372dc9705f560d857b90511a0406ac137be61b69599ce4c86c1c5310aedcc\
            4ff0b04abc93ae5c63d15e4a0157cf6ae7ba5fac85e7de6662";
        const SEC1_A: &str = "303e020101043042424242424242424242424242424242424242424242424242\
            4242424242424242424242424242424242424242424242a00706052b81040022";

        let a = SecretKey::from_bytes(&array(SCALAR_A)).expect("valid");
        let b = SecretKey::from_bytes(&array(SCALAR_B)).expect("valid");

        assert_eq!(
            hex::encode(a.public_key().to_sec1_uncompressed()),
            "0472ccde33753762245e015da92e48fa028495522dc42356c7e3df51dcf56a5e\
            19de742acd3a19f79af372dc9705f560d857b90511a0406ac137be61b69599ce\
            4c86c1c5310aedcc4ff0b04abc93ae5c63d15e4a0157cf6ae7ba5fac85e7de66\
            62"
        );
        assert_eq!(
            hex::encode(a.to_pkcs8_der().expect("encodes").as_slice()),
            PKCS8_A
        );
        assert_eq!(
            hex::encode(a.to_sec1_der().expect("encodes").as_slice()),
            SEC1_A
        );
        assert_eq!(
            hex::encode(a.diffie_hellman(&b.public_key()).as_slice()),
            "f61a077c12d9d441430f06fe745e39e29639059b4ef9d9fbefea69dda0700838\
            0c9069d349ba78d4a434cf88e17aafb4"
        );

        let from_pkcs8 = SecretKey::from_pkcs8_der(&bytes(PKCS8_A)).expect("parses");
        assert_eq!(*from_pkcs8.to_bytes(), array(SCALAR_A));
        let from_sec1 = SecretKey::from_sec1_der(&bytes(SEC1_A)).expect("parses");
        assert_eq!(*from_sec1.to_bytes(), array(SCALAR_A));
    }
}
