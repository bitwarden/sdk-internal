//! Canonical [`EncString`](crate::EncString) test vectors, shared between this crate's own tests
//! and consumers that need to exercise the same inputs — currently `bitwarden-enc-string-parser`.
//!
//! The vectors are backward-compatibility fixtures: changing a value here means every previous
//! release's data stops decrypting. Add new vectors; never edit existing ones. Generators for the
//! COSE Encrypt0 forms live alongside the tests in [`crate::enc_string::symmetric`] and
//! [`crate::store::context`] — look for `#[ignore = "Generates test vectors; run manually"]`.

/// Type 0 (`Aes256Cbc_B64`), a two-part deprecated unauthenticated CBC ciphertext. Shares its IV
/// and ciphertext bytes with [`AES256_CBC_HMAC_SHA256_ENC_STRING`] so the same decoded
/// `(iv, data)` pair proves parse parity across the two forms.
pub const AES256_CBC_ENC_STRING: &str = "0.pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==";

/// Type 2 (`Aes256Cbc_HmacSha256_B64`), a three-part authenticated CBC ciphertext.
pub const AES256_CBC_HMAC_SHA256_ENC_STRING: &str = "2.pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==|Q6PkuT+KX/axrgN9ubD5Ajk2YNwxQkgs3WJM0S0wtG8=";

/// Plaintext sealed inside [`AES256_CBC_HMAC_COSE_ENC_STRING`]. Not sensitive — the whole point is
/// that running the enc-string-parser or `EncString::decrypt_with_key` against the ciphertext
/// recovers these bytes.
pub const AES256_CBC_HMAC_COSE_PLAINTEXT: &str = "Type 7 AES-256-CBC-HMAC test vector";

/// Type 7 (`Cose_Encrypt0_B64`) sealed with an AES-256-CBC-HMAC CEK under a 16-byte Bitwarden
/// KeyId. Decrypts to [`AES256_CBC_HMAC_COSE_PLAINTEXT`] using the `aes_cbc_hmac_key` test key.
pub const AES256_CBC_HMAC_COSE_ENC_STRING: &str = "7.g1g/owE6AAERegN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFCsTs/7Lgh6WRgNHdGZULjpoQVQXYJbsJat2eG+9CcclU7mqVhwKiZITE/+y7LqmpX+A+QS7iZ3Ng/0/+zZnW/TFQ//5t5qnJl6p0GV3t804h4rSfwEGtXvI27//Uaup0KEq+XU8kwx5m4VSq8JarD48spPgxlrmpLncTpFgIh+Z6YDPc300PsAbOj+bHT+dSLFH7cRHA==";

/// Type 7 (`Cose_Encrypt0_B64`), wrapping-key variant: an AES-256-CBC-HMAC key encrypted as a
/// `BitwardenLegacyKey` payload under another AES-256-CBC-HMAC key.
pub const AES256_CBC_HMAC_COSE_WRAPPED_KEY: &str = "7.g1g+owE6AAERegN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEUKxOz/suCHpZGA0d0ZlQuOmhBVA/xHqu2ZfcJysRNmVH5qYlWHBIVgSz8gOKwZsPx3fPmRMza6dheBgQND7/vHtmRYVCp8UGYoT8WT2bgSl2vJy5QY782m9IzoXCLdLl21G0lGTRuwJtAOGfNwx1C8HR1ph44rgUug7rAP2qCc6Dfji2IXL6Y4qxblTC3LoelNcQsDgI";

/// Lowercase-hex `kid` carried in the protected header of both type 7 vectors above, derived from
/// the thumbprint of the `aes_cbc_hmac_key` composite key. Verifying this value proves that the
/// 16-byte `kid` is lifted intact from the COSE message.
pub const AES256_CBC_HMAC_COSE_KEY_ID_HEX: &str = "ac4ecffb2e087a59180d1dd19950b8e9";
