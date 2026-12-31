//! Integration tests over the real `EncString` test vectors.
//!
//! Vectors come from `bitwarden_crypto::test_vectors`, so any drift between this crate's parser
//! and the canonical format shows up here as a test failure. The vectors must never change — doing
//! so would break backward compatibility for data encrypted by previous releases.

use bitwarden_crypto::test_vectors::{
    AES256_CBC_ENC_STRING, AES256_CBC_HMAC_COSE_ENC_STRING, AES256_CBC_HMAC_COSE_KEY_ID_HEX,
    AES256_CBC_HMAC_COSE_WRAPPED_KEY, AES256_CBC_HMAC_SHA256_ENC_STRING,
};
use bitwarden_enc_string_parser::{CoseAlgorithm, ParsedEncString, parse};

/// The IV decoded from [`AES256_CBC_HMAC_SHA256_ENC_STRING`] (and [`AES256_CBC_ENC_STRING`], which
/// shares the same IV/ciphertext bytes under a different type prefix).
const EXPECTED_IV: [u8; 16] = [
    164, 196, 186, 254, 39, 19, 64, 0, 109, 186, 92, 57, 218, 154, 182, 150,
];

/// The ciphertext decoded from [`AES256_CBC_HMAC_SHA256_ENC_STRING`] and [`AES256_CBC_ENC_STRING`].
const EXPECTED_DATA: [u8; 16] = [
    93, 118, 241, 43, 16, 211, 135, 233, 150, 136, 221, 71, 140, 125, 141, 215,
];

// ----- Type 2 (Aes256_Cbc_HmacSha256) -----

#[test]
fn parses_type_2_vector() {
    let ParsedEncString::Aes256CbcHmacSha256 { iv, mac, data } =
        parse(AES256_CBC_HMAC_SHA256_ENC_STRING.to_owned())
    else {
        panic!("expected Aes256CbcHmacSha256");
    };
    assert_eq!(iv, EXPECTED_IV);
    assert_eq!(data, EXPECTED_DATA);
    assert_eq!(mac.len(), 32);
}

// ----- Type 0 (Aes256_Cbc, deprecated) -----

#[test]
fn parses_type_0_vector() {
    let ParsedEncString::Aes256Cbc { iv, data } = parse(AES256_CBC_ENC_STRING.to_owned()) else {
        panic!("expected Aes256Cbc");
    };
    assert_eq!(iv, EXPECTED_IV);
    assert_eq!(data, EXPECTED_DATA);
}

// ----- Type 7 (COSE Encrypt0) -----

#[test]
fn parses_type_7_cbc_hmac_vector() {
    let ParsedEncString::CoseEncrypt0 { header, data } =
        parse(AES256_CBC_HMAC_COSE_ENC_STRING.to_owned())
    else {
        panic!("expected CoseEncrypt0");
    };
    assert!(!data.is_empty());

    assert_eq!(
        header.key_id.as_deref(),
        Some(AES256_CBC_HMAC_COSE_KEY_ID_HEX),
    );
    assert_eq!(header.algorithm, Some(CoseAlgorithm::Aes256CbcHmacSha256));
}

#[test]
fn parses_type_7_wrapped_key_vector() {
    let ParsedEncString::CoseEncrypt0 { header, .. } =
        parse(AES256_CBC_HMAC_COSE_WRAPPED_KEY.to_owned())
    else {
        panic!("expected CoseEncrypt0");
    };
    assert_eq!(
        header.key_id.as_deref(),
        Some(AES256_CBC_HMAC_COSE_KEY_ID_HEX),
    );
    assert_eq!(header.algorithm, Some(CoseAlgorithm::Aes256CbcHmacSha256));
}

// ----- Unparseable cases, mirroring `test_from_str_unparseable_roundtrips`. -----

#[test]
fn unparseable_inputs_round_trip_raw() {
    // Each of these must parse as `Unparseable`, carrying the original string back.
    let cases = [
        "2.AAECAw==|Y3Q=|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", // 4-byte iv
        "2.AAECAwQFBgcICQoLDA0ODw==|Y3Q=|AAECAw==",                     // 4-byte mac
        "0.AAECAw==|Y3Q=",                                              // 4-byte iv
        "2.!!!!|Y3Q=|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",     // invalid base64
        "8.ABC",                                                        // unknown type
        "7.ABC|DEF",                                                    // wrong part count
    ];

    for input in cases {
        let ParsedEncString::Unparseable { raw } = parse(input.to_owned()) else {
            panic!("expected Unparseable for {input}");
        };
        assert_eq!(raw, input);
    }
}

#[test]
fn empty_input_is_unparseable() {
    let ParsedEncString::Unparseable { raw } = parse(String::new()) else {
        panic!("expected Unparseable for empty string");
    };
    assert_eq!(raw, "");
}

// ----- Legacy formats (no type prefix) -----

#[test]
fn legacy_three_part_input_is_unparseable() {
    // The no-prefix three-part form was the removed `Aes128Cbc_HmacSha256_B64` (type 1). The SDK
    // routes it through `split_enc_string` as type 1, which has no parser arm, so the final
    // classification is `Unparseable`. Match that here.
    let legacy = "pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==|Q6PkuT+KX/axrgN9ubD5Ajk2YNwxQkgs3WJM0S0wtG8=";

    let ParsedEncString::Unparseable { raw } = parse(legacy.to_owned()) else {
        panic!("expected legacy three-part form to be Unparseable");
    };
    assert_eq!(raw, legacy);
}

#[test]
fn legacy_two_part_input_classifies_as_type_0() {
    // Same payload as `AES256_CBC_ENC_STRING` but with the leading `0.` stripped.
    let legacy = "pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==";

    let ParsedEncString::Aes256Cbc { iv, data } = parse(legacy.to_owned()) else {
        panic!("expected legacy two-part form to parse as Aes256Cbc");
    };
    assert_eq!(iv, EXPECTED_IV);
    assert_eq!(data, EXPECTED_DATA);
}

// ----- Base64 permissiveness parity with `bitwarden-encoding::B64` -----

/// The SDK's `B64::try_from` strips trailing `=` and decodes without checking trailing bits in
/// the final character. The parser must accept everything the SDK accepts, so verify both
/// unpadded parts and parts with non-zero trailing bits.
#[test]
fn accepts_unpadded_base64_parts() {
    // Same IV and ciphertext as `AES256_CBC_ENC_STRING`, but every part's trailing `=` is stripped.
    let unpadded = "0.pMS6/icTQABtulw52pq2lg|XXbxKxDTh+mWiN1HjH2N1w";

    let ParsedEncString::Aes256Cbc { iv, data } = parse(unpadded.to_owned()) else {
        panic!("expected unpadded base64 to still parse as Aes256Cbc");
    };
    assert_eq!(iv, EXPECTED_IV);
    assert_eq!(data, EXPECTED_DATA);
}

#[test]
fn accepts_base64_with_nonzero_trailing_bits() {
    // Craft a type 0 input whose ciphertext part carries non-zero trailing bits. `AAB` is 3 base64
    // chars = 18 bits: two bytes `[0x00, 0x00]` plus two non-zero trailing bits (`B` = 000001).
    // Strict base64 rejects this; the SDK's `B64::try_from` accepts it via `BASE64_PERMISSIVE`'s
    // `check_trailing_bits: false`, and this parser must match.
    let permissive_input = "0.pMS6/icTQABtulw52pq2lg==|AAB";

    let ParsedEncString::Aes256Cbc { iv, data } = parse(permissive_input.to_owned()) else {
        panic!("expected base64 with trailing bits to parse under permissive decoder");
    };
    assert_eq!(iv, EXPECTED_IV);
    assert_eq!(data, vec![0x00, 0x00]);
}

/// Mirror of the example a C# consumer would write: a switch over the variant, enforcing a
/// policy such as "COSE Encrypt0 under a known key id, using an AEAD we recognize".
#[test]
fn illustrates_switch_style_validation() {
    fn is_acceptable(input: &str) -> bool {
        match parse(input.to_owned()) {
            ParsedEncString::Aes256Cbc { .. } => false, // deprecated
            ParsedEncString::Aes256CbcHmacSha256 { .. } => true,
            ParsedEncString::CoseEncrypt0 { header, .. } => {
                header.key_id.is_some() && header.algorithm.is_some()
            }
            ParsedEncString::Unparseable { .. } => false,
        }
    }

    assert!(is_acceptable(AES256_CBC_HMAC_SHA256_ENC_STRING));
    assert!(is_acceptable(AES256_CBC_HMAC_COSE_ENC_STRING));
    assert!(!is_acceptable(AES256_CBC_ENC_STRING));
    assert!(!is_acceptable("8.ABC"));
}
