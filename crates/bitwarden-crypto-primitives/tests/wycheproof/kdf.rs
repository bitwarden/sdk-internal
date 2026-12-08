//! Wycheproof vectors for the key derivation functions.
//!
//! Wycheproof does not have test vectors for Argon2.

use std::num::NonZeroU32;

use bitwarden_crypto_primitives::{hkdf, pbkdf2};
use serde::Deserialize;

use crate::{CaseInfo, Hex, Runner, load};

/// `hkdf_test_schema_v1.json`.
#[derive(Deserialize)]
struct HkdfGroup {
    tests: Vec<HkdfCase>,
}

#[derive(Deserialize)]
struct HkdfCase {
    #[serde(flatten)]
    case: CaseInfo,
    ikm: Hex,
    salt: Hex,
    info: Hex,
    size: usize,
    okm: Hex,
}

#[test]
fn hkdf_sha256() {
    const NAME: &str = "hkdf_sha256";

    let file = load::<HkdfGroup>(NAME);
    let mut runner = Runner::new(NAME);

    for group in &file.groups {
        for case in &group.tests {
            let mut okm = vec![0u8; case.size];
            let derived = hkdf::derive(Some(&case.salt), &case.ikm, &case.info, &mut okm)
                .map(|()| okm)
                .map_err(|_| ());

            runner.check(&case.case, derived, &case.okm.to_vec());
        }
    }

    runner.finish(&file, 1);
}

/// `pbkdf_test_schema.json`.
#[derive(Deserialize)]
struct PbkdfGroup {
    tests: Vec<PbkdfCase>,
}

#[derive(Deserialize)]
struct PbkdfCase {
    #[serde(flatten)]
    case: CaseInfo,
    password: Hex,
    salt: Hex,
    #[serde(rename = "iterationCount")]
    iteration_count: u32,
    #[serde(rename = "dkLen")]
    dk_len: usize,
    dk: Hex,
}

#[test]
fn pbkdf2_hmac_sha256() {
    const NAME: &str = "pbkdf2_hmacsha256";

    let file = load::<PbkdfGroup>(NAME);
    let mut runner = Runner::new(NAME);

    for group in &file.groups {
        for case in &group.tests {
            // Zero iterations are not supported.
            let Some(rounds) = NonZeroU32::new(case.iteration_count).filter(|_| case.dk_len > 0)
            else {
                runner.skip();
                continue;
            };

            let mut dk = vec![0u8; case.dk_len];
            pbkdf2::pbkdf2_hmac_sha256(&case.password, &case.salt, rounds, &mut dk);

            runner.check(&case.case, Ok(dk), &case.dk.to_vec());
        }
    }

    runner.finish(&file, 1);
}
