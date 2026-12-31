//! Wycheproof vectors for RSAES-OAEP.

use bitwarden_crypto_primitives::rsa;
use serde::Deserialize;

use crate::{CaseInfo, Hex, Runner, load};

/// `rsaes_oaep_decrypt_schema_v1.json`.
#[derive(Deserialize)]
struct OaepGroup {
    #[serde(rename = "privateKeyPkcs8")]
    private_key_pkcs8: Hex,
    tests: Vec<OaepCase>,
}

#[derive(Deserialize)]
struct OaepCase {
    #[serde(flatten)]
    case: CaseInfo,
    msg: Hex,
    ct: Hex,
    label: Hex,
}

/// Runs one OAEP file. The facade fixes the label to empty, so labelled cases are skipped.
fn run_oaep(name: &str, hash: rsa::OaepHash) {
    let file = load::<OaepGroup>(name);
    let mut runner = Runner::new(name);

    for group in &file.groups {
        let key = rsa::PrivateKey::from_pkcs8_der(&group.private_key_pkcs8).expect("key parses");

        for case in &group.tests {
            if !case.label.is_empty() {
                runner.skip();
                continue;
            }

            let decrypted = key
                .decrypt_oaep(hash, &case.ct)
                .map(|plaintext| plaintext.to_vec())
                .map_err(|_| ());

            runner.check(&case.case, decrypted, &case.msg.to_vec());
        }
    }

    runner.finish(&file, 1);
}

#[test]
fn rsa_oaep_sha1() {
    run_oaep("rsa_oaep_2048_sha1_mgf1sha1", rsa::OaepHash::Sha1);
}

#[test]
fn rsa_oaep_sha256() {
    for name in [
        "rsa_oaep_2048_sha256_mgf1sha256",
        "rsa_oaep_3072_sha256_mgf1sha256",
        "rsa_oaep_4096_sha256_mgf1sha256",
    ] {
        run_oaep(name, rsa::OaepHash::Sha256);
    }
}
