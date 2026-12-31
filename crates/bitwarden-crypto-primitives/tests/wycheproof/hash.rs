//! Wycheproof vectors for HMAC and KMAC256.
//!
//! Wycheproof does not have test vectors for SHA-1, SHA-2, SHA-3.

use bitwarden_crypto_primitives::{hmac, kmac256};
use serde::Deserialize;

use crate::{CaseInfo, Hex, Runner, load};

/// `mac_test_schema_v1.json`.
#[derive(Deserialize)]
struct MacGroup {
    #[serde(rename = "tagSize")]
    tag_size: usize,
    tests: Vec<MacCase>,
}

#[derive(Deserialize)]
struct MacCase {
    #[serde(flatten)]
    case: CaseInfo,
    key: Hex,
    msg: Hex,
    tag: Hex,
}

/// Runs one HMAC file. Groups with a truncated tag are checked against the matching prefix.
fn run_hmac(name: &str, alg: hmac::HashAlg) {
    let file = load::<MacGroup>(name);
    let mut runner = Runner::new(name);
    let digest_bits = hmac::hmac(alg, &[], &[]).len() * 8;

    for group in &file.groups {
        let supported = group.tag_size <= digest_bits && group.tag_size % 8 == 0;

        for case in &group.tests {
            if !supported {
                runner.skip();
                continue;
            }

            let full = hmac::hmac(alg, &case.key, &case.msg);
            let truncated = full[..group.tag_size / 8].to_vec();

            // Computing a MAC never rejects, so the case is a verification: the tag matches or not.
            runner.check_accepted(&case.case, truncated == *case.tag);
        }
    }

    runner.finish(&file, 1);
}

#[test]
fn hmac_sha1() {
    run_hmac("hmac_sha1", hmac::HashAlg::Sha1);
}

#[test]
fn hmac_sha256() {
    run_hmac("hmac_sha256", hmac::HashAlg::Sha256);
}

#[test]
fn hmac_sha384() {
    run_hmac("hmac_sha384", hmac::HashAlg::Sha384);
}

#[test]
fn hmac_sha512() {
    run_hmac("hmac_sha512", hmac::HashAlg::Sha512);
}

/// Runs the KMAC256 file. KMAC binds the output length, so each tag is computed at `tagSize`
/// rather than truncated.
#[test]
fn kmac256_no_customization() {
    let name = "kmac256_no_customization";
    let file = load::<MacGroup>(name);
    let mut runner = Runner::new(name);

    for group in &file.groups {
        for case in &group.tests {
            let mut tag = vec![0u8; group.tag_size / 8];
            kmac256::kmac256(&case.key, &case.msg, &[], &mut tag)
                .expect("tag sizes are >= 128 bits");

            runner.check_accepted(&case.case, tag == *case.tag);
        }
    }

    runner.finish(&file, file.number_of_tests);
}
