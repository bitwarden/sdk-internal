//! Wycheproof vectors for key encapsulation: ML-KEM.
//!
//! Encapsulation takes its randomness internally, so the `*_encaps` files cannot be replayed for
//! their ciphertext. They are run for what they do reach: every one of their invalid cases is an
//! encapsulation key that must be rejected — not reduced, too short, too long, or overflowing the
//! modulus.

use bitwarden_crypto_primitives::{ml_kem_768, ml_kem_1024};
use serde::Deserialize;

use crate::{CaseInfo, Hex, Runner, Verdict, load};

/// `mlkem_test_schema.json`: a seed, the key it expands to, and one decapsulation.
#[derive(Deserialize)]
struct MlKemGroup {
    tests: Vec<MlKemCase>,
}

#[derive(Deserialize)]
struct MlKemCase {
    #[serde(flatten)]
    case: CaseInfo,
    seed: Hex,
    /// Encapsulation key. Absent when the case is invalid.
    #[serde(default)]
    ek: Hex,
    c: Hex,
    /// Shared secret. Empty when the case is invalid.
    #[serde(rename = "K")]
    k: Hex,
}

/// `mlkem_keygen_seed_test_schema.json`. The expanded private key is not compared: the facade
/// keeps a key as its seed and never serializes the expansion.
#[derive(Deserialize)]
struct KeyGenGroup {
    tests: Vec<KeyGenCase>,
}

#[derive(Deserialize)]
struct KeyGenCase {
    #[serde(flatten)]
    case: CaseInfo,
    seed: Hex,
    ek: Hex,
}

/// `mlkem_encaps_test_schema.json`.
#[derive(Deserialize)]
struct EncapsGroup {
    tests: Vec<EncapsCase>,
}

#[derive(Deserialize)]
struct EncapsCase {
    #[serde(flatten)]
    case: CaseInfo,
    ek: Hex,
}

/// Declares the three runners for one parameter set.
macro_rules! ml_kem_tests {
    ($module:ident, $decaps_test:ident, $keygen_test:ident, $encaps_test:ident, $prefix:expr) => {
        /// Expands the seed, then decapsulates the published ciphertext.
        #[test]
        fn $decaps_test() {
            const NAME: &str = $prefix;

            let file = load::<MlKemGroup>(NAME);
            let mut runner = Runner::new(NAME);

            for group in &file.groups {
                for case in &group.tests {
                    let key = <&[u8; $module::SEED_LEN]>::try_from(&*case.seed)
                        .map(|seed| $module::DecapsulationKey::from_seed(seed))
                        .map_err(|_| ());

                    let shared = key
                        .as_ref()
                        .map_err(|_| ())
                        .and_then(|key| key.decapsulate(&case.c).map_err(|_| ()))
                        .map(|secret| secret.to_vec());

                    runner.check(&case.case, shared, &case.k.to_vec());

                    // A seed that did not expand is already recorded as a rejection.
                    let Ok(key) = key else {
                        continue;
                    };

                    if case.case.result == Verdict::Valid && !case.ek.is_empty() {
                        let derived = key.encapsulation_key().to_bytes();
                        runner.also(&case.case, &derived, &case.ek.to_vec(), "key expansion");
                    }
                }
            }

            runner.finish(&file, 1);
        }

        /// Expands the seed and compares the encapsulation key.
        #[test]
        fn $keygen_test() {
            const NAME: &str = concat!($prefix, "_keygen_seed");

            let file = load::<KeyGenGroup>(NAME);
            let mut runner = Runner::new(NAME);

            for group in &file.groups {
                for case in &group.tests {
                    let derived = <&[u8; $module::SEED_LEN]>::try_from(&*case.seed)
                        .map(|seed| {
                            $module::DecapsulationKey::from_seed(seed)
                                .encapsulation_key()
                                .to_bytes()
                        })
                        .map_err(|_| ());

                    runner.check(&case.case, derived, &case.ek.to_vec());
                }
            }

            runner.finish(&file, 1);
        }

        /// Parses the encapsulation key, which is what every invalid case in the file exercises.
        #[test]
        fn $encaps_test() {
            const NAME: &str = concat!($prefix, "_encaps");

            let file = load::<EncapsGroup>(NAME);
            let mut runner = Runner::new(NAME);

            for group in &file.groups {
                for case in &group.tests {
                    let accepted = $module::EncapsulationKey::from_bytes(&case.ek).is_ok();

                    runner.check_accepted(&case.case, accepted);
                }
            }

            runner.finish(&file, 1);
        }
    };
}

ml_kem_tests!(
    ml_kem_768,
    ml_kem_768_decapsulate,
    ml_kem_768_keygen,
    ml_kem_768_encapsulation_key,
    "mlkem_768"
);

ml_kem_tests!(
    ml_kem_1024,
    ml_kem_1024_decapsulate,
    ml_kem_1024_keygen,
    ml_kem_1024_encapsulation_key,
    "mlkem_1024"
);
