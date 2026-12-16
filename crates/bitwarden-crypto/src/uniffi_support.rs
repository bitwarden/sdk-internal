use std::{num::NonZeroU32, str::FromStr};

use bitwarden_sensitive_value::ExposeSensitive;
use bitwarden_uniffi_error::convert_result;

use crate::{
    CryptoError, EncString, EncodingError, KeyId, PublicKey, SignedPublicKey, SymmetricCryptoKey,
    UnsignedSharedKey,
    compat::LegacyCompatSymmetricKeyEnvelope,
    safe::{
        DataEnvelope, HighEntropySecret, PasswordProtectedKeyEnvelope, SecretProtectedKeyEnvelope,
    },
};

uniffi::custom_type!(NonZeroU32, u32, {
    remote,
    try_lift: |val| {
        convert_result(NonZeroU32::new(val).ok_or(CryptoError::ZeroNumber))
    },
    lower: |obj| obj.get(),
});

uniffi::custom_type!(SymmetricCryptoKey, String, {
    remote,
    try_lift: |val| {
        convert_result(SymmetricCryptoKey::try_from(val.as_str().to_string()))
    },
    lower: |obj| obj.to_base64().to_string(),
});

uniffi::custom_type!(EncString, String, {
    try_lift: |val| {
        convert_result(EncString::from_str(&val))
    },
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(KeyId, String, {
    try_lift: |val| {
        convert_result(KeyId::from_str(&val))
    },
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(UnsignedSharedKey, String, {
    try_lift: |val| {
        convert_result(UnsignedSharedKey::from_str(&val))
    },
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(SignedPublicKey, String, {
    try_lift: |val| {
        convert_result(SignedPublicKey::from_str(&val))
    },
    lower: |obj| obj.into(),
});

uniffi::custom_type!(PublicKey, String, {
    try_lift: |val| {
        convert_result(PublicKey::from_str(&val)
            .map_err(|_e| EncodingError::InvalidBase64Encoding))
    },
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(DataEnvelope, String, {
    try_lift: |val| convert_result(DataEnvelope::from_str(val.as_str())),
    lower: |obj| obj.to_string(),
});

// Parsing cannot fail: input that matches no known format becomes `Unparseable` and fails on
// unseal, not at the FFI boundary.
uniffi::custom_type!(LegacyCompatSymmetricKeyEnvelope, String, {
    try_lift: |val| Ok(LegacyCompatSymmetricKeyEnvelope::from(val)),
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(PasswordProtectedKeyEnvelope, String, {
    remote,
    try_lift: |val| convert_result(PasswordProtectedKeyEnvelope::from_str(&val)),
    lower: |obj| obj.into(),
});

uniffi::custom_type!(SecretProtectedKeyEnvelope, String, {
    remote,
    try_lift: |val| convert_result(SecretProtectedKeyEnvelope::from_str(&val)),
    lower: |obj| obj.into(),
});

uniffi::custom_type!(HighEntropySecret, Vec<u8>, {
    try_lift: |val| Ok(HighEntropySecret::from_internal(&val)),
    // EXPOSE: the UniFFI lowering needs the raw bytes to cross the FFI boundary; this round-trips
    // the same secret the caller provided. The Uniffi implementation is responsible for making
    // sure the secret is not logged.
    lower: |obj| obj.as_bytes().expose_owned().to_vec(),
});

#[cfg(test)]
mod tests {
    use uniffi::{FfiConverter, Lift, Lower};

    use super::*;

    #[test]
    fn test_legacy_compat_symmetric_key_envelope_lift_accepts_any_string() {
        for input in ["", "not base64!", "9.garbage", "2.bad"] {
            let lowered = <String as Lower<crate::UniFfiTag>>::lower(input.to_string());
            let lifted =
                <LegacyCompatSymmetricKeyEnvelope as Lift<crate::UniFfiTag>>::try_lift(lowered)
                    .unwrap();
            assert!(matches!(
                lifted,
                LegacyCompatSymmetricKeyEnvelope::Unparseable { .. }
            ));
            let lowered_again =
                <LegacyCompatSymmetricKeyEnvelope as Lower<crate::UniFfiTag>>::lower(lifted);
            let round_trip =
                <String as FfiConverter<crate::UniFfiTag>>::try_lift(lowered_again).unwrap();
            assert_eq!(round_trip, input);
        }
    }
}
