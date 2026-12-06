//! Known-answer tests from [draft-ietf-lamps-pq-composite-kem-23].
//!
//! Appendix F contains combiner test vectors; Appendix G contains decapsulation test vectors.
//! `test_vectors.json` holds the Appendix G vectors for the algorithms this module instantiates,
//! copied from [draft-ietf-lamps-pq-composite-kem-23].
//!
//! Appendix G ciphertexts are checked by decapsulation; encapsulation is checked by round trips.
//!
//! [draft-ietf-lamps-pq-composite-kem-23]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23

use bitwarden_encoding::B64;
use serde::Deserialize;

use super::*;

const TEST_VECTORS: &str = include_str!("test_vectors.json");

/// One Appendix G case: a key pair, a ciphertext, and the shared secret it decapsulates to.
#[derive(Deserialize)]
struct TestVector {
    #[serde(rename = "tcId")]
    tc_id: String,
    /// Encapsulation key.
    ek: B64,
    /// Decapsulation key, raw (not the PKCS#8 form).
    dk: B64,
    /// Ciphertext.
    c: B64,
    /// Shared secret `c` decapsulates to.
    k: B64,
}

fn vector(tc_id: &str) -> TestVector {
    serde_json::from_str::<Vec<TestVector>>(TEST_VECTORS)
        .expect("test vectors are valid JSON")
        .into_iter()
        .find(|vector| vector.tc_id == tc_id)
        .unwrap_or_else(|| panic!("no test vector {tc_id}"))
}

/// Checks a composite case end to end: the private key parses and re-serializes byte for byte,
/// it rederives the published public key, and it decapsulates to the published shared secret.
fn assert_composite_kat<A: CompositeMlKem>(tc_id: &str) {
    let vector = vector(tc_id);

    let dk = CompositeDecapsulationKey::<A>::from_bytes(vector.dk.as_bytes())
        .expect("decapsulation key parses");

    assert_eq!(dk.to_bytes().as_slice(), vector.dk.as_bytes());
    assert_eq!(dk.encapsulation_key().to_bytes(), vector.ek.as_bytes());

    let shared_secret =
        CompositeKem::<A>::decapsulate(&dk, vector.c.as_bytes()).expect("decapsulation succeeds");

    assert_eq!(shared_secret.as_slice(), vector.k.as_bytes());
}

/// Checks the ML-KEM component alone, against the standalone ML-KEM cases.
fn assert_ml_kem_kat<P: PostQuantumKem>(tc_id: &str) {
    let vector = vector(tc_id);

    let dk = P::decapsulation_key_from_seed(vector.dk.as_bytes()).expect("seed expands");

    assert_eq!(
        P::encode_encapsulation_key(&P::encapsulation_key(&dk)),
        vector.ek.as_bytes()
    );

    let shared_secret = P::decapsulate(&dk, vector.c.as_bytes()).expect("decapsulation succeeds");

    assert_eq!(shared_secret.as_slice(), vector.k.as_bytes());
}

/// Checks that a freshly generated key pair encapsulates and decapsulates to the same secret, and
/// that both keys and the ciphertext survive serialization.
fn assert_round_trip<A: CompositeMlKem>() {
    let (ek, dk) = CompositeKem::<A>::make_key_pair().expect("key generation succeeds");

    let (ciphertext, sender_secret) =
        CompositeKem::<A>::encapsulate(&ek).expect("encapsulation succeeds");
    assert_eq!(ciphertext.len(), CompositeKem::<A>::CIPHERTEXT_LEN);

    let receiver_secret =
        CompositeKem::<A>::decapsulate(&dk, &ciphertext).expect("decapsulation succeeds");
    assert_eq!(sender_secret, receiver_secret);

    let reparsed_dk = CompositeDecapsulationKey::<A>::from_bytes(&dk.to_bytes())
        .expect("decapsulation key round-trips");
    assert_eq!(
        CompositeKem::<A>::decapsulate(&reparsed_dk, &ciphertext).expect("decapsulation succeeds"),
        receiver_secret
    );

    let reparsed_ek = CompositeEncapsulationKey::<A>::from_bytes(&ek.to_bytes())
        .expect("encapsulation key round-trips");
    assert_eq!(reparsed_ek.to_bytes(), ek.to_bytes());
    assert_eq!(dk.encapsulation_key().to_bytes(), ek.to_bytes());
}

mod appendix_f_combiner {
    use super::*;

    /// Runs one Appendix F example: the five hex inputs must hash to the published shared secret.
    fn assert_example(
        mlkem_ss: &str,
        trad_ss: &str,
        trad_ct: &str,
        trad_pk: &str,
        label: &[u8],
        expected_ss: &str,
    ) {
        let decode = |value: &str| hex::decode(value).expect("test input is valid hex");

        let shared_secret = kem_combiner(
            &decode(mlkem_ss),
            &decode(trad_ss),
            &decode(trad_ct),
            &decode(trad_pk),
            label,
        );

        assert_eq!(hex::encode(shared_secret.as_slice()), expected_ss);
    }

    #[test]
    fn example_1_ml_kem_768_ecdh_p256() {
        assert_example(
            "ca48920ded22e063f98a79a4091508678b7042cab63f78c571ff392e82612d43",
            "ef1c92443aaf987000e3470d34332b4c53ff0cdd4554b6bf377bf7bdb677d3d0",
            "041d155f6d3078d7e2cd4f9f758947029795dd9ab6d6e92d81d19171270cdefcd4abb682edbb22faf961\
             ce75fc688109931bfa24468f646b97eca4d57d5f5e7610",
            "04ba2bfbf7b91182eb1fad54a2940c8b1dfd53de55fa3c02d199a3159ff73d38d29aa94f32e3e82bcc99b\
             165320297149455997d7c3ea5ac97cd987d3e80396a3e",
            // id-MLKEM768-ECDH-P256-SHA3-256, not instantiated here.
            b"MLKEM768-P256",
            "d6c69aa6e986b620a2777d8cf1fb6be1b2255d6efae0566deb34c882b38846ee",
        );
    }

    #[test]
    fn example_2_ml_kem_768_x25519() {
        assert_example(
            "461b74b074818906edcd2fd976008caca5247f496670ae86e34abe35e62a7ae1",
            "4c62bd6d6f76294f3c14d7e79dbf56e4bf82cb1fb803accfaf2a59c1663a8843",
            "0ec7210a4aa22bb75af9243f95a6ccf857e872efbe5e77e8e917b56178fa473f",
            "1e9d4f72d56cef589864e102c6d6fa86cd3ac5163839556f7555ad083f37b03b",
            // id-MLKEM768-X25519-SHA3-256, not instantiated here. The draft gives this label
            // only in hex.
            &[0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c],
            "21ee673fdeac21dd78ef13bc8432a50c0ac31893cbe97d14c0e82f5fe4a28d98",
        );
    }

    #[test]
    fn example_3_ml_kem_1024_ecdh_p384() {
        assert_example(
            "c0f87f0c53fa8e2ba192a494694d37d1e3cf99c65e0dc5f69b2cc044b3fb205d",
            "4d52b7ef430382f479603207c0b8f7aa5bc35d8758835007e39a2642ad65e635d674db7a5513889657fb2\
             4e4e228a098",
            "0401a5b81dcb51290a0eb142b9032d5a37503164b7a20ac0e3b52dc54f9b0b7c9fdd2699a59563a0b9ad0\
             e54478846faeab72b92275e1fbb8b963bcc6e80e30c089fbe4ed8d47ec76951db94aede46e679d5692eeb\
             1d1b150d5b2e6660dc67c469",
            "0468cc4acc5dd85edbcbf25bae7ee7dcacec2968ea7ee57fc91311cb9c47d4a24c3854e5ce3e5d0b309fd\
             a493224520f2870496eb16571108b3deafd72c1df17edc302fbb8b60bae44d93177e6df5278e4667a090a\
             2d59a2076f41d693975e8d19",
            MlKem1024EcdhP384::LABEL,
            "eb60f6c80a309ad4158d7b02f2cf8c947faead96ebbd85c3f62a94868ffddca4",
        );
    }

    /// Changing the label changes the shared secret.
    #[test]
    fn label_is_bound_into_the_shared_secret() {
        let input = [0u8; 32];

        assert_ne!(
            kem_combiner(&input, &input, &input, &input, MlKem768EcdhP384::LABEL),
            kem_combiner(&input, &input, &input, &input, MlKem1024EcdhP384::LABEL)
        );
    }
}

mod appendix_g_ml_kem {
    use super::*;

    #[test]
    fn id_alg_ml_kem_768() {
        assert_ml_kem_kat::<MlKem768>("id-alg-ml-kem-768");
    }

    #[test]
    fn id_alg_ml_kem_1024() {
        assert_ml_kem_kat::<MlKem1024>("id-alg-ml-kem-1024");
    }
}

mod appendix_g_composite {
    use super::*;

    #[test]
    fn id_ml_kem_768_ecdh_p384() {
        assert_composite_kat::<MlKem768EcdhP384>("id-MLKEM768-ECDH-P384-SHA3-256");
    }

    #[test]
    fn id_ml_kem_1024_ecdh_p384() {
        assert_composite_kat::<MlKem1024EcdhP384>("id-MLKEM1024-ECDH-P384-SHA3-256");
    }

    #[test]
    fn id_ml_kem_1024_ecdh_p521() {
        assert_composite_kat::<MlKem1024EcdhP521>("id-MLKEM1024-ECDH-P521-SHA3-256");
    }
}

mod round_trip {
    use super::*;

    #[test]
    fn ml_kem_768_ecdh_p384() {
        assert_round_trip::<MlKem768EcdhP384>();
    }

    #[test]
    fn ml_kem_1024_ecdh_p384() {
        assert_round_trip::<MlKem1024EcdhP384>();
    }

    #[test]
    fn ml_kem_1024_ecdh_p521() {
        assert_round_trip::<MlKem1024EcdhP521>();
    }
}

mod rejects {
    use super::*;

    #[test]
    fn ciphertext_of_the_wrong_length() {
        let vector = vector("id-MLKEM768-ECDH-P384-SHA3-256");
        let dk = CompositeDecapsulationKey::<MlKem768EcdhP384>::from_bytes(vector.dk.as_bytes())
            .expect("decapsulation key parses");

        let truncated = &vector.c.as_bytes()[..vector.c.as_bytes().len() - 1];

        assert_eq!(
            CompositeKem::<MlKem768EcdhP384>::decapsulate(&dk, truncated),
            Err(CompositeKemError::WrongLength {
                expected: CompositeKem::<MlKem768EcdhP384>::CIPHERTEXT_LEN,
                actual: truncated.len(),
            })
        );
    }

    #[test]
    fn encapsulation_key_of_the_wrong_length() {
        let vector = vector("id-MLKEM768-ECDH-P384-SHA3-256");
        let truncated = &vector.ek.as_bytes()[..vector.ek.as_bytes().len() - 1];

        assert!(matches!(
            CompositeEncapsulationKey::<MlKem768EcdhP384>::from_bytes(truncated),
            Err(CompositeKemError::WrongLength { expected, actual })
                if expected == CompositeEncapsulationKey::<MlKem768EcdhP384>::LEN
                    && actual == truncated.len()
        ));
    }

    #[test]
    fn encapsulation_key_whose_point_is_off_the_curve() {
        let vector = vector("id-MLKEM768-ECDH-P384-SHA3-256");
        let mut bytes = vector.ek.as_bytes().to_vec();

        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;

        assert!(matches!(
            CompositeEncapsulationKey::<MlKem768EcdhP384>::from_bytes(&bytes),
            Err(CompositeKemError::MalformedComponent)
        ));
    }

    /// A mangled ML-KEM ciphertext decapsulates to a different secret (implicit rejection,
    /// [§3.5]).
    ///
    /// [§3.5]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-3.5
    #[test]
    fn mangled_ml_kem_ciphertext_yields_a_different_secret() {
        let vector = vector("id-MLKEM768-ECDH-P384-SHA3-256");
        let dk = CompositeDecapsulationKey::<MlKem768EcdhP384>::from_bytes(vector.dk.as_bytes())
            .expect("decapsulation key parses");

        let mut ciphertext = vector.c.as_bytes().to_vec();
        ciphertext[0] ^= 0x01;

        let shared_secret = CompositeKem::<MlKem768EcdhP384>::decapsulate(&dk, &ciphertext)
            .expect("ML-KEM rejects implicitly");

        assert_ne!(shared_secret.as_slice(), vector.k.as_bytes());
    }
}
