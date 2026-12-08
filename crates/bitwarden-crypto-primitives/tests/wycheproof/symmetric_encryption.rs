//! Wycheproof vectors for the symmetric ciphers.

use bitwarden_crypto_primitives::{Error, aes_cbc, aes_gcm, xchacha20_poly1305};
use serde::Deserialize;

use crate::{CaseInfo, Hex, Runner, Verdict, load};

/// `aead_test_schema_v1.json`.
#[derive(Deserialize)]
struct AeadGroup {
    #[serde(rename = "keySize")]
    key_size: usize,
    #[serde(rename = "ivSize")]
    iv_size: usize,
    #[serde(rename = "tagSize")]
    tag_size: usize,
    tests: Vec<AeadCase>,
}

#[derive(Deserialize)]
struct AeadCase {
    #[serde(flatten)]
    case: CaseInfo,
    key: Hex,
    iv: Hex,
    aad: Hex,
    msg: Hex,
    ct: Hex,
    tag: Hex,
}

/// The tag is appended to the ciphertext, which is how both AEAD facades take it.
fn sealed(case: &AeadCase) -> Vec<u8> {
    [&*case.ct, &*case.tag].concat()
}

/// An AEAD facade's `encrypt`, which appends the tag to the ciphertext.
type Seal<const KEY_LEN: usize, const NONCE_LEN: usize> =
    fn(&[u8; KEY_LEN], &[u8; NONCE_LEN], &[u8], &[u8]) -> Vec<u8>;

/// An AEAD facade's `decrypt`, which takes `ciphertext || tag`.
type Open<const KEY_LEN: usize, const NONCE_LEN: usize> =
    fn(&[u8; KEY_LEN], &[u8; NONCE_LEN], &[u8], &[u8]) -> Result<Vec<u8>, Error>;

/// Runs an AEAD file against `open` and `seal`, keeping only the groups whose parameters the
/// facade offers.
fn run_aead<const KEY_LEN: usize, const NONCE_LEN: usize>(
    name: &str,
    tag_bits: usize,
    seal: Seal<KEY_LEN, NONCE_LEN>,
    open: Open<KEY_LEN, NONCE_LEN>,
) {
    let file = load::<AeadGroup>(name);
    let mut runner = Runner::new(name);

    for group in &file.groups {
        let supported = group.key_size == KEY_LEN * 8
            && group.iv_size == NONCE_LEN * 8
            && group.tag_size == tag_bits;

        for case in &group.tests {
            if !supported {
                runner.skip();
                continue;
            }

            let key: &[u8; KEY_LEN] = (&*case.key).try_into().expect("group fixes the key size");
            let nonce: &[u8; NONCE_LEN] =
                (&*case.iv).try_into().expect("group fixes the nonce size");

            let opened = open(key, nonce, &case.aad, &sealed(case)).map_err(|_| ());
            runner.check(&case.case, opened, &case.msg.to_vec());

            // Encryption is deterministic given the nonce, so a valid case also fixes the
            // ciphertext our own encrypt must produce.
            if case.case.result == Verdict::Valid {
                let resealed = seal(key, nonce, &case.aad, &case.msg);
                runner.also(&case.case, &resealed, &sealed(case), "encryption");
            }
        }
    }

    runner.finish(&file, 1);
}

#[test]
fn aes_256_gcm() {
    run_aead::<{ aes_gcm::KEY_LEN }, { aes_gcm::NONCE_LEN }>(
        "aes_gcm",
        aes_gcm::TAG_LEN * 8,
        aes_gcm::encrypt,
        aes_gcm::decrypt,
    );
}

#[test]
fn xchacha20_poly1305_aead() {
    run_aead::<{ xchacha20_poly1305::KEY_LEN }, { xchacha20_poly1305::NONCE_LEN }>(
        "xchacha20_poly1305",
        xchacha20_poly1305::TAG_LEN * 8,
        xchacha20_poly1305::encrypt,
        xchacha20_poly1305::decrypt,
    );
}

/// `ind_cpa_test_schema_v1.json`.
#[derive(Deserialize)]
struct IndCpaGroup {
    #[serde(rename = "keySize")]
    key_size: usize,
    tests: Vec<IndCpaCase>,
}

#[derive(Deserialize)]
struct IndCpaCase {
    #[serde(flatten)]
    case: CaseInfo,
    key: Hex,
    iv: Hex,
    msg: Hex,
    ct: Hex,
}

/// Wycheproof calls PKCS#7 padding PKCS#5, the name RFC 8018 uses for the 8-byte-block variant.
#[test]
fn aes_256_cbc_pkcs7() {
    const NAME: &str = "aes_cbc_pkcs5";

    let file = load::<IndCpaGroup>(NAME);
    let mut runner = Runner::new(NAME);

    for group in &file.groups {
        let supported = group.key_size == aes_cbc::KEY_LEN * 8;

        for case in &group.tests {
            if !supported {
                runner.skip();
                continue;
            }

            let key: &[u8; aes_cbc::KEY_LEN] =
                (&*case.key).try_into().expect("group fixes the key size");
            let iv: &[u8; aes_cbc::IV_LEN] = (&*case.iv).try_into().expect("CBC fixes the IV size");

            let decrypted = aes_cbc::decrypt_pkcs7(key, iv, &case.ct).map_err(|_| ());
            runner.check(&case.case, decrypted, &case.msg.to_vec());

            if case.case.result == Verdict::Valid {
                let reencrypted = aes_cbc::encrypt_pkcs7(key, iv, &case.msg);
                runner.also(&case.case, &reencrypted, &case.ct.to_vec(), "encryption");
            }
        }
    }

    runner.finish(&file, 1);
}
