//! Project Wycheproof test vectors run against the primitives.
//!
//! Wycheproof collects the inputs that have historically broken crypto libraries — malformed
//! points, degenerate parameters, edge-case lengths.
//!
//! Vectors are copies of upstream files in `third_party/wycheproof`, which records the source
//! commit.
//!
//! Each file is a [test vector schema] of `testGroups`, each holding the parameters shared by its
//! `tests`. A case carries a `result`: `valid` must succeed and produce the published answer,
//! `invalid` must be rejected, and `acceptable` is left to the implementation — those run only to
//! prove they neither panic nor return a wrong answer.
//!
//! Tests are skipped if the required API or algorithm is not implemented. Cases where the
//! implementation has a known, accepted bug are recorded in [`KNOWN_GAPS`].
//!
//! [test vector schema]: https://github.com/C2SP/wycheproof/tree/main/schemas

mod dh;
mod digital_signatures;
mod hash;
mod kdf;
mod kem;
mod public_key_encryption;
mod symmetric_encryption;

use std::{fmt::Debug, path::PathBuf};

use serde::{Deserialize, de::DeserializeOwned};

/// Vector files, relative to the crate root.
const VECTOR_DIR: &str = "../../third_party/wycheproof/testvectors_v1";

/// A case our dependencies answer the wrong way.
struct Gap {
    /// Vector file, without the `_test.json` suffix.
    file: &'static str,
    tc_id: u32,
    reason: &'static str,
}

/// RFC 8017 §7.1.2 step 3.g rejects an OAEP padded message whose leading byte Y is nonzero. rsa
/// 0.10.0 ignores Y instead ([RustCrypto/RSA#770]), as [draft-irtf-cfrg-rsa-guidance §7]
/// requires, so it decrypts these to the plaintext.
///
/// [RustCrypto/RSA#770]: https://github.com/RustCrypto/RSA/pull/770
/// [draft-irtf-cfrg-rsa-guidance §7]: https://www.ietf.org/archive/id/draft-irtf-cfrg-rsa-guidance-10.html#section-7
const RSA_OAEP_IGNORES_Y: &str = "rsa 0.10.0 ignores the leading byte of EM (RustCrypto/RSA#770)";

/// Cases that fail today, each with why.
const KNOWN_GAPS: &[Gap] = &[
    Gap {
        file: "rsa_oaep_2048_sha1_mgf1sha1",
        tc_id: 23,
        reason: RSA_OAEP_IGNORES_Y,
    },
    Gap {
        file: "rsa_oaep_2048_sha256_mgf1sha256",
        tc_id: 23,
        reason: RSA_OAEP_IGNORES_Y,
    },
    Gap {
        file: "rsa_oaep_3072_sha256_mgf1sha256",
        tc_id: 23,
        reason: RSA_OAEP_IGNORES_Y,
    },
    Gap {
        file: "rsa_oaep_4096_sha256_mgf1sha256",
        tc_id: 23,
        reason: RSA_OAEP_IGNORES_Y,
    },
];

#[derive(Deserialize)]
struct TestFile<G> {
    #[serde(rename = "numberOfTests")]
    number_of_tests: usize,
    #[serde(rename = "testGroups")]
    groups: Vec<G>,
}

/// Represents the expected outcome.
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Verdict {
    /// Must succeed and produce the published answer.
    Valid,
    /// Must be rejected.
    Invalid,
    /// Either outcome is conformant.
    Acceptable,
}

/// Fields common to every case, flattened into the per-schema structs.
#[derive(Deserialize)]
struct CaseInfo {
    #[serde(rename = "tcId")]
    tc_id: u32,
    /// Absent in the ML-KEM schemas.
    #[serde(default)]
    comment: String,
    result: Verdict,
}

/// A hex-encoded byte string.
#[derive(Deserialize, Default)]
#[serde(transparent)]
struct Hex(#[serde(deserialize_with = "from_hex")] Vec<u8>);

impl std::ops::Deref for Hex {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

fn from_hex<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    let encoded = String::deserialize(deserializer)?;

    hex::decode(&encoded).map_err(serde::de::Error::custom)
}

/// Reads and parses one vector file.
fn load<G: DeserializeOwned>(name: &str) -> TestFile<G> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(VECTOR_DIR)
        .join(format!("{name}_test.json"));

    let contents = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));

    serde_json::from_str(&contents).unwrap_or_else(|error| panic!("parse {name}: {error}"))
}

/// Runs the cases of one file and reports every mismatch at once, rather than stopping at the
/// first.
struct Runner {
    file: String,
    ran: usize,
    skipped: usize,
    failures: Vec<String>,
    /// Known gaps that passed, which means the entry is stale.
    fixed: Vec<String>,
    /// Known gaps whose case ran, passing or not.
    visited_gaps: Vec<u32>,
}

impl Runner {
    fn new(file: &str) -> Self {
        Self {
            file: file.to_owned(),
            ran: 0,
            skipped: 0,
            failures: Vec::new(),
            fixed: Vec::new(),
            visited_gaps: Vec::new(),
        }
    }

    fn skip(&mut self) {
        self.skipped += 1;
    }

    fn gap(&self, tc_id: u32) -> Option<&'static Gap> {
        KNOWN_GAPS
            .iter()
            .find(|gap| gap.file == self.file && gap.tc_id == tc_id)
    }

    /// For a case, checks whether there is a gap, and records failures / fixes.
    fn record(&mut self, case: &CaseInfo, failure: Option<String>) {
        self.ran += 1;

        let gap = self.gap(case.tc_id);
        if let Some(gap) = gap {
            self.visited_gaps.push(gap.tc_id);
        }

        match (gap, failure) {
            (None, Some(message)) => self
                .failures
                .push(format!("tcId {} ({}): {message}", case.tc_id, case.comment)),
            (Some(gap), None) => self
                .fixed
                .push(format!("tcId {} ({})", gap.tc_id, gap.reason)),
            // A known gap that still fails, or a case without a gap that passes: as expected.
            _ => {}
        }
    }

    /// Checks an operation that returns a value: `Ok` with the computed answer, or `Err` when the
    /// input was rejected. An operation that cannot reject, such as computing a MAC, goes through
    /// [`Runner::check_accepted`] instead.
    fn check<T: PartialEq + Debug>(
        &mut self,
        case: &CaseInfo,
        outcome: Result<T, ()>,
        expected: &T,
    ) {
        let failure = match (case.result, outcome) {
            (Verdict::Valid, Ok(actual)) if &actual != expected => {
                Some(format!("valid, but produced {actual:?}"))
            }
            (Verdict::Valid, Err(())) => Some("valid, but was rejected".to_owned()),
            (Verdict::Invalid, Ok(_)) => Some("invalid, but was accepted".to_owned()),
            (Verdict::Acceptable, Ok(actual)) if &actual != expected => Some(format!(
                "succeeded with {actual:?}, not the published answer"
            )),
            _ => None,
        };

        self.record(case, failure);
    }

    /// Records a second expectation on a case `check` already counted, such as the encryption
    /// direction of a decryption vector.
    ///
    /// ```ignore
    /// // An AES-CBC vector is checked as a decryption...
    /// let decrypted = aes_cbc::decrypt_pkcs7(key, iv, &case.ct).map_err(|_| ());
    /// runner.check(&case.case, decrypted, &case.msg.to_vec());
    ///
    /// // ...and, being deterministic, also fixes the ciphertext encryption must produce.
    /// let reencrypted = aes_cbc::encrypt_pkcs7(key, iv, &case.msg);
    /// runner.also(&case.case, &reencrypted, &case.ct.to_vec(), "encryption");
    /// ```
    fn also<T: PartialEq + Debug>(
        &mut self,
        case: &CaseInfo,
        actual: &T,
        expected: &T,
        what: &str,
    ) {
        if actual == expected {
            return;
        }

        self.failures.push(format!(
            "tcId {} ({}): {what} produced {actual:?}",
            case.tc_id, case.comment
        ));
    }

    /// Checks a verify-style operation, which has no value to compare.
    fn check_accepted(&mut self, case: &CaseInfo, accepted: bool) {
        let failure = match (case.result, accepted) {
            (Verdict::Valid, false) => Some("valid, but was rejected".to_owned()),
            (Verdict::Invalid, true) => Some("invalid, but was accepted".to_owned()),
            _ => None,
        };

        self.record(case, failure);
    }

    /// Asserts every case was visited, at least `minimum` ran, nothing failed outside
    /// [`KNOWN_GAPS`], and every listed gap for this file ran and still fails.
    fn finish<G>(self, file: &TestFile<G>, minimum: usize) {
        let name = &self.file;

        assert_eq!(
            self.ran + self.skipped,
            file.number_of_tests,
            "{name}: visited {} of {} cases",
            self.ran + self.skipped,
            file.number_of_tests
        );
        assert!(
            self.ran >= minimum,
            "{name}: ran {} cases, expected at least {minimum}",
            self.ran
        );
        assert!(
            self.failures.is_empty(),
            "{name}: {} of {} cases failed:\n  {}",
            self.failures.len(),
            self.ran,
            self.failures.join("\n  ")
        );

        assert!(
            self.fixed.is_empty(),
            "{name}: now passing, so drop the KNOWN_GAPS entries:\n  {}",
            self.fixed.join("\n  ")
        );

        let unvisited: Vec<String> = KNOWN_GAPS
            .iter()
            .filter(|gap| gap.file == self.file && !self.visited_gaps.contains(&gap.tc_id))
            .map(|gap| format!("tcId {} ({})", gap.tc_id, gap.reason))
            .collect();
        assert!(
            unvisited.is_empty(),
            "{name}: KNOWN_GAPS entries whose case never ran:\n  {}",
            unvisited.join("\n  ")
        );
    }
}

/// A case for which `Ok` is returned but for which the answer is incorrect must be rejected.
#[test]
fn runner_fails_an_accepted_invalid_case() {
    let case = CaseInfo {
        tc_id: 1,
        comment: String::new(),
        result: Verdict::Invalid,
    };
    let mut runner = Runner::new("self-test");

    runner.check(&case, Ok(vec![0x42]), &Vec::new());

    assert_eq!(runner.failures.len(), 1);
}

/// A [`KNOWN_GAPS`] entry whose case never ran is stale too: a typo in its file name, or a case
/// that became skipped.
#[test]
#[should_panic(expected = "never ran")]
fn runner_fails_an_unvisited_gap() {
    let file = TestFile::<()> {
        number_of_tests: 0,
        groups: Vec::new(),
    };

    Runner::new("rsa_oaep_2048_sha1_mgf1sha1").finish(&file, 0);
}
