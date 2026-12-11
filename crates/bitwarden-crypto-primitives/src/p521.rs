//! NIST P-521 keys and ECDH.

nist_curve_module!(p521, 66);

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
}
