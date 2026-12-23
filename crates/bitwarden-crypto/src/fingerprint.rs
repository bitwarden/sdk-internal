//! # Fingerprint
//!
//! Provides a way to derive fingerprints from fingerprint material and public keys. This is most
//! commonly used for account fingerprints, where the fingerprint material is the user's id and the
//! public key is the user's public key.

use bitwarden_crypto_primitives::{hkdf, sha256};
use num_bigint::BigUint;
use num_traits::cast::ToPrimitive;
use thiserror::Error;

use crate::{
    CoseKeyThumbprintExt, CryptoError, PublicKey, RawPublicKey, error::Result,
    wordlist::EFF_LONG_WORD_LIST,
};

/// Minimum entropy of a word phrase fingerprint, in bits.
const MINIMUM_ENTROPY_BITS: usize = 64;

/// Leading thumbprint bytes shown in a composite ML-KEM fingerprint.
const THUMBPRINT_FINGERPRINT_BYTES: usize = 16;

/// Bytes per space-separated group in a hex fingerprint.
const HEX_GROUP_BYTES: usize = 2;

#[cfg(feature = "wasm")]
#[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
const TS_CUSTOM_TYPES: &'static str = r#"
export type Fingerprint = Tagged<string, "Fingerprint">;
"#;

/// A value a user compares out of band to verify that a public key belongs to who they expect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprint(String);

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

bitwarden_ffi::impl_wire_string!(
    Fingerprint,
    parse = |wire: String| Ok::<_, std::convert::Infallible>(Fingerprint(wire)),
    format = |value: Fingerprint| value.0,
);

/// Returns the fingerprint a user compares to verify that `public_key` belongs to
/// `fingerprint_material`'s owner. Composite ML-KEM fingerprints do not depend on
/// `fingerprint_material`.
pub fn calculate_fingerprint(
    fingerprint_material: &str,
    public_key: &PublicKey,
) -> Result<Fingerprint> {
    let fingerprint = match public_key.inner() {
        RawPublicKey::RsaOaepSha1(_) => {
            // SHA-256 of the SPKI DER.
            let key_hash = sha256::digest(&public_key.to_encoded()?);

            let mut fingerprint_hash = [0u8; 32];
            hkdf::expand(
                &key_hash,
                fingerprint_material.as_bytes(),
                &mut fingerprint_hash,
            )
            .map_err(|_| CryptoError::InvalidKeyLen)?;

            // Words from the EFF long word list, read from the hash as a big-endian integer.
            let entropy_per_word = (EFF_LONG_WORD_LIST.len() as f64).log2();
            let num_words = (MINIMUM_ENTROPY_BITS as f64 / entropy_per_word).ceil() as usize;
            let entropy_available = fingerprint_hash.len() * 4;
            if num_words as f64 * entropy_per_word > entropy_available as f64 {
                return Err(FingerprintError::EntropyTooSmall.into());
            }

            let mut hash_number = BigUint::from_bytes_be(&fingerprint_hash);
            let mut phrase = Vec::with_capacity(num_words);
            for _ in 0..num_words {
                let index = (hash_number.clone() % EFF_LONG_WORD_LIST.len())
                    .to_usize()
                    .expect("Remainder is less than EFF_LONG_WORD_LIST.len()");
                hash_number /= EFF_LONG_WORD_LIST.len();

                phrase.push(EFF_LONG_WORD_LIST[index]);
            }

            phrase.join("-")
        }
        // https://www.rfc-editor.org/rfc/rfc9679
        RawPublicKey::MlKem1024EcdhP384 { .. } => {
            let thumbprint = public_key.thumbprint()?;

            // Uppercase hex in groups of four characters, e.g. `ABCD EF01 2345`.
            thumbprint.as_bytes()[..THUMBPRINT_FINGERPRINT_BYTES]
                .chunks(HEX_GROUP_BYTES)
                .map(|group| {
                    group
                        .iter()
                        .map(|byte| format!("{byte:02X}"))
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join(" ")
        }
    };

    Ok(Fingerprint(fingerprint))
}

#[derive(Debug, Error)]
pub enum FingerprintError {
    #[error("Entropy is too small")]
    EntropyTooSmall,
}

#[cfg(test)]
mod tests {
    use bitwarden_encoding::B64;

    use super::calculate_fingerprint;
    use crate::{
        KeyId, PublicKey, SpkiPublicKeyBytes, cose::composite_kem_key::CompositeKemCosePublicKey,
    };

    #[test]
    fn test_fingerprint() {
        let user_id = "a09726a0-9590-49d1-a5f5-afe300b6a515";
        let key: &[u8] = &[
            48, 130, 1, 34, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0, 3, 130, 1, 15,
            0, 48, 130, 1, 10, 2, 130, 1, 1, 0, 187, 38, 44, 241, 110, 205, 89, 253, 25, 191, 126,
            84, 121, 202, 61, 223, 189, 244, 118, 212, 74, 139, 130, 97, 115, 164, 167, 106, 191,
            188, 233, 218, 196, 250, 187, 146, 125, 160, 150, 49, 198, 224, 176, 10, 0, 143, 99,
            230, 232, 160, 51, 104, 154, 211, 33, 80, 170, 4, 68, 80, 219, 115, 167, 114, 156, 227,
            125, 193, 128, 123, 39, 254, 191, 124, 63, 129, 44, 63, 18, 56, 161, 48, 158, 0, 27,
            146, 2, 99, 136, 75, 21, 135, 6, 118, 12, 26, 251, 184, 172, 249, 53, 78, 210, 46, 143,
            17, 104, 202, 65, 173, 229, 219, 233, 144, 163, 101, 216, 238, 152, 54, 158, 1, 195,
            50, 203, 21, 226, 12, 82, 170, 175, 170, 160, 21, 247, 248, 80, 97, 123, 0, 152, 116,
            229, 126, 221, 199, 155, 194, 192, 51, 207, 177, 240, 160, 84, 241, 41, 88, 176, 53,
            111, 28, 173, 177, 232, 158, 22, 79, 133, 152, 31, 32, 12, 196, 147, 58, 57, 50, 252,
            208, 131, 150, 179, 132, 178, 150, 234, 251, 143, 125, 163, 144, 20, 46, 71, 168, 252,
            164, 86, 120, 124, 56, 252, 206, 210, 236, 212, 139, 127, 189, 236, 40, 46, 2, 238, 13,
            216, 40, 48, 85, 133, 229, 181, 155, 176, 217, 241, 154, 153, 213, 112, 222, 72, 219,
            197, 3, 219, 56, 77, 109, 47, 72, 251, 131, 36, 240, 96, 169, 31, 82, 93, 166, 242, 3,
            33, 213, 2, 3, 1, 0, 1,
        ];
        let public_key = PublicKey::from_der(&SpkiPublicKeyBytes::from(key)).unwrap();
        assert_eq!(
            "turban-deftly-anime-chatroom-unselfish",
            calculate_fingerprint(user_id, &public_key)
                .unwrap()
                .to_string()
        );
    }

    #[test]
    fn test_calculate_fingerprint_composite_key() {
        let public_key = composite_public_key();

        assert_eq!(
            "90C6 7395 C603 2B9C EEA9 14E1 F060 055E",
            calculate_fingerprint("a09726a0-9590-49d1-a5f5-afe300b6a515", &public_key)
                .unwrap()
                .to_string()
        );
    }

    #[test]
    fn test_calculate_fingerprint_composite_key_ignores_key_id() {
        let public_key = composite_public_key();
        let mut cose_key =
            CompositeKemCosePublicKey::decode(&public_key.to_encoded().unwrap()).unwrap();
        cose_key.key_id = KeyId::try_from([0xff; 16].as_slice()).unwrap();
        let renamed_key = PublicKey::from_encoded(&cose_key.encode()).unwrap();

        assert_ne!(public_key.key_id(), renamed_key.key_id());
        assert_eq!(
            calculate_fingerprint("a09726a0-9590-49d1-a5f5-afe300b6a515", &public_key).unwrap(),
            calculate_fingerprint("a09726a0-9590-49d1-a5f5-afe300b6a515", &renamed_key).unwrap()
        );
    }

    /// Composite ML-KEM-1024 + ECDH-P384 public key, COSE_Key encoded.
    const COMPOSITE_PUBLIC_KEY: &str = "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";

    fn composite_public_key() -> PublicKey {
        let public_key: B64 = COMPOSITE_PUBLIC_KEY.parse().unwrap();

        PublicKey::from_encoded(public_key.as_bytes()).unwrap()
    }
}
