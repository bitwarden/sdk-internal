#![doc = include_str!("../README.md")]

use std::str::FromStr;

use bitwarden_crypto::{EncString, SymmetricKeyAlgorithm};

uniffi::setup_scaffolding!();

/// A structural view of a Bitwarden [`EncString`](bitwarden_crypto::EncString).
///
/// Produced by [`parse`]. The variant identifies which on-wire format the string is in; the
/// associated data exposes the parts a caller can inspect without decryption.
///
/// Parsing never raises an error. Any input `bitwarden-crypto` would classify as
/// [`EncString::Unparseable`] surfaces here as [`ParsedEncString::Unparseable`] and carries the
/// original string back.
#[derive(uniffi::Enum, Debug, Clone, PartialEq, Eq)]
pub enum ParsedEncString {
    /// Type `0` — AES-256-CBC without authentication.
    ///
    /// Deprecated. Must not be used to encrypt new data: no MAC means ciphertext integrity cannot
    /// be verified. Old vault data may still be stored in this form.
    Aes256Cbc {
        /// 16-byte initialization vector.
        iv: Vec<u8>,
        /// Ciphertext.
        data: Vec<u8>,
    },
    /// Type `2` — AES-256-CBC in Encrypt-then-MAC form with HMAC-SHA256.
    Aes256CbcHmacSha256 {
        /// 16-byte initialization vector.
        iv: Vec<u8>,
        /// 32-byte HMAC-SHA256 tag over IV `||` ciphertext.
        mac: Vec<u8>,
        /// Ciphertext.
        data: Vec<u8>,
    },
    /// Type `7` — RFC 9052 COSE Encrypt0.
    ///
    /// The protected-header fields the server needs to classify the message are surfaced in
    /// `header`; the raw CBOR message stays in `data`. When the inner CBOR is malformed or the
    /// headers are missing, `header` fields are `None` — the server should treat an
    /// unrecognized or missing algorithm as "reject".
    CoseEncrypt0 {
        /// Parsed subset of the COSE protected header.
        header: CoseEncrypt0Header,
        /// The full CBOR-encoded COSE Encrypt0 message (without the leading `7.` prefix).
        data: Vec<u8>,
    },
    /// The input matches no known variant: unknown type byte, wrong number of parts, invalid
    /// base64, or wrong fixed-size part length.
    Unparseable {
        /// The original input string, returned unchanged so callers can log or echo it.
        raw: String,
    },
}

/// Subset of the COSE Encrypt0 protected header the server uses to classify ciphertext.
///
/// Both fields are lifted via [`EncString::key_id`](bitwarden_crypto::EncString::key_id) and
/// [`EncString::algorithm`](bitwarden_crypto::EncString::algorithm), so the shape checks they
/// apply (a `kid` that is not a 16-byte Bitwarden
/// [`KeyId`](bitwarden_crypto::KeyId), an algorithm outside the supported set) apply here too.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CoseEncrypt0Header {
    /// Lowercase hex of the protected-header `kid`. `None` when `EncString::key_id` returns
    /// `None`.
    pub key_id: Option<String>,
    /// Content-encryption algorithm declared in the protected header. `None` when
    /// `EncString::algorithm` returns `None`.
    pub algorithm: Option<CoseAlgorithm>,
}

/// COSE content-encryption algorithms the Bitwarden stack emits.
///
/// Mirrors [`SymmetricKeyAlgorithm`](bitwarden_crypto::SymmetricKeyAlgorithm); extending the SDK
/// with a new algorithm means extending this enum in lockstep. Any algorithm the server encounters
/// that is outside the SDK's supported set surfaces as [`CoseEncrypt0Header::algorithm`] being
/// `None` — the caller should treat that as "unrecognized, reject".
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoseAlgorithm {
    /// COSE-registered `A256GCM`. Not currently emitted by clients, kept for completeness.
    Aes256Gcm,
    /// XAES-256-GCM (<https://c2sp.org/XAES-256-GCM>).
    XAes256Gcm,
    /// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03).
    XChaCha20Poly1305,
    /// AES-256-CBC-HMAC-SHA256 used as an Encrypt-then-MAC AEAD.
    Aes256CbcHmacSha256,
}

/// Parses the string form of an `EncString`.
///
/// Delegates to [`EncString::from_str`](bitwarden_crypto::EncString) so this crate and the rest of
/// the SDK accept exactly the same inputs. Never errors — unknown or malformed inputs become
/// [`ParsedEncString::Unparseable`], matching `EncString::Unparseable`. Strictness is the caller's
/// job: a server that wants to reject deprecated or malformed ciphertext should match on the
/// returned variant.
#[uniffi::export]
pub fn parse(input: String) -> ParsedEncString {
    // `EncString::from_str` is infallible, so this cannot error.
    match EncString::from_str(&input) {
        Ok(enc) => to_parsed(enc, input),
        Err(_) => ParsedEncString::Unparseable { raw: input },
    }
}

/// Converts a [`bitwarden_crypto::EncString`] into the UniFFI-friendly [`ParsedEncString`] view.
///
/// `raw` is only consumed for the `Unparseable` arm, where callers want the original input back.
/// `EncString` is `ZeroizeOnDrop`, so the data cannot be moved out — it is cloned here instead.
fn to_parsed(enc: EncString, raw: String) -> ParsedEncString {
    match &enc {
        EncString::Aes256Cbc_B64 { iv, data } => ParsedEncString::Aes256Cbc {
            iv: iv.to_vec(),
            data: data.clone(),
        },
        EncString::Aes256Cbc_HmacSha256_B64 { iv, mac, data } => {
            ParsedEncString::Aes256CbcHmacSha256 {
                iv: iv.to_vec(),
                mac: mac.to_vec(),
                data: data.clone(),
            }
        }
        EncString::Cose_Encrypt0_B64 { data } => ParsedEncString::CoseEncrypt0 {
            header: CoseEncrypt0Header {
                key_id: enc.key_id().as_ref().map(ToString::to_string),
                algorithm: enc.algorithm().map(cose_algorithm_of),
            },
            data: data.clone(),
        },
        EncString::Unparseable { .. } => ParsedEncString::Unparseable { raw },
    }
}

fn cose_algorithm_of(alg: SymmetricKeyAlgorithm) -> CoseAlgorithm {
    match alg {
        SymmetricKeyAlgorithm::Aes256Gcm => CoseAlgorithm::Aes256Gcm,
        SymmetricKeyAlgorithm::XAes256Gcm => CoseAlgorithm::XAes256Gcm,
        SymmetricKeyAlgorithm::XChaCha20Poly1305 => CoseAlgorithm::XChaCha20Poly1305,
        SymmetricKeyAlgorithm::Aes256CbcHmac => CoseAlgorithm::Aes256CbcHmacSha256,
    }
}
