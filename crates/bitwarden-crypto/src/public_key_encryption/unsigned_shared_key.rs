use std::{borrow::Cow, fmt::Display, str::FromStr};

use bitwarden_crypto_primitives::rsa::OaepHash;
use bitwarden_encoding::{B64, FromStrVisitor};
pub use internal::UnsignedSharedKey;
use serde::Deserialize;

use crate::{
    BitwardenLegacyKeyBytes, KeyId, KeySlotIds, KeyStoreContext, PrivateKey, PublicKey,
    RawPrivateKey, RawPublicKey, SymmetricCryptoKey,
    cose::{self, ContentNamespace},
    enc_string::{from_b64_vec, split_enc_string},
    error::{CryptoError, EncStringParseError, Result, UnsupportedOperationError},
    rsa::encrypt_rsa2048_oaep_sha1,
    slow_crypto_span::{SlowCryptoOp, measure},
};
// This module is a workaround to avoid deprecated warnings that come from the ZeroizeOnDrop
// macro expansion
#[allow(deprecated)]
mod internal {
    #[cfg(feature = "wasm")]
    #[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
    const TS_CUSTOM_TYPES: &'static str = r#"
    export type UnsignedSharedKey = Tagged<string, "UnsignedSharedKey">;
    "#;

    /// # Encrypted string primitive
    ///
    /// WARNING: This should not be used for new cryptographic constructions, since it does not
    /// provide sender authentication, or cryptographic namespacing.
    ///
    /// [UnsignedSharedKey] is a Bitwarden specific primitive that represents an
    /// asymmetrically encrypted symmetric key. Since the symmetric key is directly encrypted
    /// with the public key, without any further signature, the receiver cannot guarantee the
    /// senders identity.
    ///
    /// [UnsignedSharedKey] type allows for different encryption algorithms
    /// to be used which is represented by the different variants of the enum.
    ///
    /// ## Note
    ///
    /// For backwards compatibility we will rarely if ever be able to remove support for decrypting
    /// old variants, but we should be opinionated in which variants are used for encrypting.
    ///
    /// ## Variants
    /// - [Rsa2048_OaepSha256_B64](UnsignedSharedKey::Rsa2048_OaepSha256_B64)
    /// - [Rsa2048_OaepSha1_B64](UnsignedSharedKey::Rsa2048_OaepSha1_B64)
    /// - [CoseEncrypt](UnsignedSharedKey::CoseEncrypt)
    ///
    /// ## Serialization
    ///
    /// [UnsignedSharedKey] implements [std::fmt::Display] and [std::str::FromStr] to allow
    /// for easy serialization and uses a custom scheme to represent the different variants.
    ///
    /// The scheme is one of the following schemes:
    /// - `[type].[data]`
    /// - `[data]` for [CoseEncrypt](UnsignedSharedKey::CoseEncrypt)
    ///
    /// Where:
    /// - `[type]`: is a digit number representing the variant.
    /// - `[data]`: is the encrypted data.
    #[allow(missing_docs)]
    #[derive(Clone, zeroize::ZeroizeOnDrop, PartialEq)]
    #[allow(unused, non_camel_case_types)]
    pub enum UnsignedSharedKey {
        /// 3
        Rsa2048_OaepSha256_B64 { data: Vec<u8> },
        /// 4
        Rsa2048_OaepSha1_B64 { data: Vec<u8> },
        /// 5
        #[deprecated]
        Rsa2048_OaepSha256_HmacSha256_B64 { data: Vec<u8>, mac: Vec<u8> },
        /// 6
        #[deprecated]
        Rsa2048_OaepSha1_HmacSha256_B64 { data: Vec<u8>, mac: Vec<u8> },
        /// Tagged COSE_Encrypt to a composite ML-KEM key, with a namespace. Serialized without a
        /// type prefix.
        CoseEncrypt { data: Vec<u8> },
    }
}

/// To avoid printing sensitive information, [UnsignedSharedKey] debug prints to
/// `UnsignedSharedKey`.
impl std::fmt::Debug for UnsignedSharedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnsignedSharedKey").finish()
    }
}

/// Deserializes an [UnsignedSharedKey] from a string.
impl FromStr for UnsignedSharedKey {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Base64 has no '.', so a string without one is an unprefixed COSE_Encrypt.
        if !s.contains('.') {
            let data = from_b64_vec(s)?;
            cose::unsigned_shared_key::parse(&data)?;
            return Ok(UnsignedSharedKey::CoseEncrypt { data });
        }

        let (enc_type, parts) = split_enc_string(s);
        match (enc_type, parts.len()) {
            ("3", 1) => {
                let data = from_b64_vec(parts[0])?;
                Ok(UnsignedSharedKey::Rsa2048_OaepSha256_B64 { data })
            }
            ("4", 1) => {
                let data = from_b64_vec(parts[0])?;
                Ok(UnsignedSharedKey::Rsa2048_OaepSha1_B64 { data })
            }
            #[allow(deprecated)]
            ("5", 2) => {
                let data = from_b64_vec(parts[0])?;
                let mac: Vec<u8> = from_b64_vec(parts[1])?;
                Ok(UnsignedSharedKey::Rsa2048_OaepSha256_HmacSha256_B64 { data, mac })
            }
            #[allow(deprecated)]
            ("6", 2) => {
                let data = from_b64_vec(parts[0])?;
                let mac: Vec<u8> = from_b64_vec(parts[1])?;
                Ok(UnsignedSharedKey::Rsa2048_OaepSha1_HmacSha256_B64 { data, mac })
            }

            (enc_type, parts) => Err(EncStringParseError::InvalidTypeAsymm {
                enc_type: enc_type.to_string(),
                parts,
            }
            .into()),
        }
    }
}

impl Display for UnsignedSharedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parts: Vec<&[u8]> = match self {
            UnsignedSharedKey::CoseEncrypt { data } => {
                return write!(f, "{}", B64::from(data.as_slice()));
            }
            UnsignedSharedKey::Rsa2048_OaepSha256_B64 { data } => vec![data],
            UnsignedSharedKey::Rsa2048_OaepSha1_B64 { data } => vec![data],
            #[allow(deprecated)]
            UnsignedSharedKey::Rsa2048_OaepSha256_HmacSha256_B64 { data, mac } => {
                vec![data, mac]
            }
            #[allow(deprecated)]
            UnsignedSharedKey::Rsa2048_OaepSha1_HmacSha256_B64 { data, mac } => {
                vec![data, mac]
            }
        };

        let encoded_parts: Vec<String> = parts
            .iter()
            .map(|part| B64::from(*part).to_string())
            .collect();

        let Some(enc_type) = self.enc_type() else {
            return Err(std::fmt::Error);
        };
        write!(f, "{}.{}", enc_type, encoded_parts.join("|"))?;

        Ok(())
    }
}

bitwarden_ffi::impl_wire_string!(UnsignedSharedKey);

#[cfg(feature = "wasm")]
impl TryFrom<wasm_bindgen::JsValue> for UnsignedSharedKey {
    type Error = CryptoError;

    fn try_from(value: wasm_bindgen::JsValue) -> Result<Self, Self::Error> {
        let string = value
            .as_string()
            .ok_or(EncStringParseError::NoType)
            .map_err(CryptoError::from)?;
        Self::from_str(&string)
    }
}

impl<'de> Deserialize<'de> for UnsignedSharedKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_str(FromStrVisitor::new())
    }
}

impl serde::Serialize for UnsignedSharedKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl UnsignedSharedKey {
    /// Encapsulate a symmetric key, to be shared asymmetrically. Produces a
    /// [UnsignedSharedKey::Rsa2048_OaepSha1_B64] variant. Note, this does not sign the data
    /// and thus does not guarantee sender authenticity.
    #[deprecated(note = "Use encapsulate() instead")]
    pub fn encapsulate_key_unsigned(
        encapsulated_key: &SymmetricCryptoKey,
        encapsulation_key: &PublicKey,
    ) -> Result<UnsignedSharedKey> {
        match encapsulation_key.inner() {
            RawPublicKey::RsaOaepSha1(rsa_public_key) => {
                Ok(UnsignedSharedKey::Rsa2048_OaepSha1_B64 {
                    data: encrypt_rsa2048_oaep_sha1(
                        rsa_public_key,
                        encapsulated_key.to_encoded().as_ref(),
                    )?,
                })
            }
            // Composite keys require a namespace; use encapsulate().
            RawPublicKey::MlKem1024EcdhP384 { .. } => Err(CryptoError::OperationNotSupported(
                UnsupportedOperationError::EncryptionNotImplementedForKey,
            )),
        }
    }

    /// Encapsulate a symmetric key, to be shared asymmetrically. Produces a
    /// [UnsignedSharedKey::Rsa2048_OaepSha1_B64] variant for RSA keys, which carries no
    /// namespace, and a [UnsignedSharedKey::CoseEncrypt] variant bound to `namespace` for composite
    /// ML-KEM keys. Note, this does not sign the data and thus does not guarantee sender
    /// authenticity.
    pub fn encapsulate<Ids: KeySlotIds>(
        key_to_encapsulate: Ids::Symmetric,
        encapsulation_key: &PublicKey,
        namespace: UnsignedSharedKeyNamespace,
        ctx: &KeyStoreContext<Ids>,
    ) -> Result<UnsignedSharedKey> {
        // Internal usage to the crypto crate is allowed
        #[expect(deprecated)]
        let encapsulated_key = ctx.dangerous_get_symmetric_key(key_to_encapsulate)?;

        match encapsulation_key.inner() {
            RawPublicKey::RsaOaepSha1(_) => {
                // Will be replaced once callers have been moved over
                #[expect(deprecated)]
                Self::encapsulate_key_unsigned(encapsulated_key, encapsulation_key)
            }
            RawPublicKey::MlKem1024EcdhP384 { key, key_id } => Ok(UnsignedSharedKey::CoseEncrypt {
                data: cose::unsigned_shared_key::encapsulate(
                    encapsulated_key,
                    key,
                    key_id,
                    namespace,
                )?,
            }),
        }
    }

    /// Key ID of the encapsulated key. [UnsignedSharedKey::CoseEncrypt] only; other variants
    /// return `None`.
    pub fn contained_key_id(&self) -> Result<Option<KeyId>> {
        match self {
            UnsignedSharedKey::CoseEncrypt { data } => Ok(Some(
                cose::unsigned_shared_key::parse(data)?.contained_key_id(),
            )),
            _ => Ok(None),
        }
    }

    /// Key ID of the public key the key was encapsulated to. [UnsignedSharedKey::CoseEncrypt]
    /// only; other variants return `None`.
    pub fn encrypted_by_key_id(&self) -> Result<Option<KeyId>> {
        match self {
            UnsignedSharedKey::CoseEncrypt { data } => Ok(Some(
                cose::unsigned_shared_key::parse(data)?.recipient_key_id(),
            )),
            _ => Ok(None),
        }
    }

    /// The numerical representation of the encryption type of the [UnsignedSharedKey].
    /// [UnsignedSharedKey::CoseEncrypt] has none.
    const fn enc_type(&self) -> Option<u8> {
        match self {
            UnsignedSharedKey::Rsa2048_OaepSha256_B64 { .. } => Some(3),
            UnsignedSharedKey::Rsa2048_OaepSha1_B64 { .. } => Some(4),
            #[allow(deprecated)]
            UnsignedSharedKey::Rsa2048_OaepSha256_HmacSha256_B64 { .. } => Some(5),
            #[allow(deprecated)]
            UnsignedSharedKey::Rsa2048_OaepSha1_HmacSha256_B64 { .. } => Some(6),
            UnsignedSharedKey::CoseEncrypt { .. } => None,
        }
    }

    /// The OAEP hash and ciphertext of an RSA variant.
    fn rsa_oaep_parts(&self) -> Option<(OaepHash, &[u8])> {
        match self {
            UnsignedSharedKey::Rsa2048_OaepSha256_B64 { data } => Some((OaepHash::Sha256, data)),
            UnsignedSharedKey::Rsa2048_OaepSha1_B64 { data } => Some((OaepHash::Sha1, data)),
            #[allow(deprecated)]
            UnsignedSharedKey::Rsa2048_OaepSha256_HmacSha256_B64 { data, .. } => {
                Some((OaepHash::Sha256, data))
            }
            #[allow(deprecated)]
            UnsignedSharedKey::Rsa2048_OaepSha1_HmacSha256_B64 { data, .. } => {
                Some((OaepHash::Sha1, data))
            }
            UnsignedSharedKey::CoseEncrypt { .. } => None,
        }
    }
}

impl UnsignedSharedKey {
    /// Decapsulate a symmetric key using an asymmetric decapsulation key from the key store.
    /// Returns the key ID of the decapsulated symmetric key added to the context.
    ///
    /// RSA variants carry no namespace and decapsulate under any `namespace`.
    /// [UnsignedSharedKey::CoseEncrypt] requires a matching `namespace`.
    pub fn decapsulate<Ids: KeySlotIds>(
        &self,
        decapsulation_key: Ids::Private,
        namespace: UnsignedSharedKeyNamespace,
        ctx: &mut KeyStoreContext<Ids>,
    ) -> Result<Ids::Symmetric> {
        // Internal usage to the crypto crate is allowed
        #[expect(deprecated)]
        let private_key = ctx.dangerous_get_private_key(decapsulation_key)?;

        let key = match (self, private_key.inner()) {
            (
                UnsignedSharedKey::CoseEncrypt { data },
                RawPrivateKey::MlKem1024EcdhP384 { key, key_id },
            ) => {
                let parsed = cose::unsigned_shared_key::parse(data)?;
                cose::unsigned_shared_key::decapsulate(&parsed, key, key_id, namespace)
            }
            #[expect(deprecated)]
            _ => Self::decapsulate_key_unsigned(self, private_key),
        }
        .map_err(|_| CryptoError::KeyDecrypt)?;
        Ok(ctx.add_local_symmetric_key(key))
    }

    /// Decapsulate a symmetric key, shared asymmetrically.
    /// Note: The shared key does not have a sender signature and sender authenticity is not
    /// guaranteed.
    #[deprecated(note = "Use decapsulate() instead")]
    pub fn decapsulate_key_unsigned(
        &self,
        decapsulation_key: &PrivateKey,
    ) -> Result<SymmetricCryptoKey> {
        match decapsulation_key.inner() {
            RawPrivateKey::RsaOaepSha1(rsa_private_key) => {
                let (hash, data) = self.rsa_oaep_parts().ok_or(CryptoError::KeyDecrypt)?;
                let key_data = measure(SlowCryptoOp::RsaDecrypt, || {
                    rsa_private_key.decrypt_oaep(hash, data)
                })
                .map_err(|_| CryptoError::KeyDecrypt)?;
                SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(key_data.as_slice()))
            }
            // Composite keys require a namespace; use decapsulate().
            RawPrivateKey::MlKem1024EcdhP384 { .. } => Err(CryptoError::OperationNotSupported(
                UnsupportedOperationError::DecryptionNotImplementedForKey,
            )),
        }
    }
}

/// Content namespace of an [UnsignedSharedKey].
#[derive(Debug, Copy, Clone, PartialEq)]
pub enum UnsignedSharedKeyNamespace {
    /// An organization key shared with an organization member.
    OrganizationKey = 1,
    /// A user key shared with an emergency access grantee.
    EmergencyAccess = 2,
    /// A user key shared with an organization for account recovery.
    AccountRecovery = 3,
    /// A user key shared with a passkey PRF key pair.
    PasskeyPrf = 4,
    /// A user key shared with a trusted device key pair.
    TrustedDeviceEncryption = 5,
    /// A provider key shared with a provider member.
    ProviderKey = 6,
    /// A user key shared with a device that requested login.
    AuthRequest = 7,
    #[cfg(test)]
    /// Example namespace for testing purposes.
    ExampleNamespace = -3,
    #[cfg(test)]
    /// Another example namespace for testing purposes.
    ExampleNamespace2 = -4,
}

impl TryFrom<i128> for UnsignedSharedKeyNamespace {
    type Error = ();

    fn try_from(value: i128) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(UnsignedSharedKeyNamespace::OrganizationKey),
            2 => Ok(UnsignedSharedKeyNamespace::EmergencyAccess),
            3 => Ok(UnsignedSharedKeyNamespace::AccountRecovery),
            4 => Ok(UnsignedSharedKeyNamespace::PasskeyPrf),
            5 => Ok(UnsignedSharedKeyNamespace::TrustedDeviceEncryption),
            6 => Ok(UnsignedSharedKeyNamespace::ProviderKey),
            7 => Ok(UnsignedSharedKeyNamespace::AuthRequest),
            #[cfg(test)]
            -3 => Ok(UnsignedSharedKeyNamespace::ExampleNamespace),
            #[cfg(test)]
            -4 => Ok(UnsignedSharedKeyNamespace::ExampleNamespace2),
            _ => Err(()),
        }
    }
}

impl From<UnsignedSharedKeyNamespace> for i128 {
    fn from(value: UnsignedSharedKeyNamespace) -> Self {
        value as i128
    }
}

impl ContentNamespace for UnsignedSharedKeyNamespace {}

/// Usually we wouldn't want to expose UnsignedSharedKeys in the API or the schemas.
/// But during the transition phase we will expose endpoints using the UnsignedSharedKey
/// type.
impl schemars::JsonSchema for UnsignedSharedKey {
    fn schema_name() -> Cow<'static, str> {
        "UnsignedSharedKey".into()
    }

    fn json_schema(generator: &mut schemars::generate::SchemaGenerator) -> schemars::Schema {
        generator.subschema_for::<String>()
    }
}

#[cfg(test)]
mod tests {
    use schemars::schema_for;

    use super::UnsignedSharedKey;
    use crate::{PrivateKey, SymmetricCryptoKey};

    const RSA_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCXRVrCX+2hfOQS
8HzYUS2oc/jGVTZpv+/Ryuoh9d8ihYX9dd0cYh2tl6KWdFc88lPUH11Oxqy20Rk2
e5r/RF6T9yM0Me3NPnaKt+hlhLtfoc0h86LnhD56A9FDUfuI0dVnPcrwNv0YJIo9
4LwxtbqBULNvXl6wJ7WAbODrCQy5ZgMVg+iH+gGpwiqsZqHt+KuoHWcN53MSPDfa
F4/YMB99U3TziJMOOJask1TEEnakMPln11PczNDazT17DXIxYrbPfutPdh6sLs6A
QOajdZijfEvepgnOe7cQ7aeatiOJFrjTApKPGxOVRzEMX4XS4xbyhH0QxQeB6l16
l8C0uxIBAgMBAAECggEASaWfeVDA3cVzOPFSpvJm20OTE+R6uGOU+7vh36TX/POq
92qBuwbd0h0oMD32FxsXywd2IxtBDUSiFM9699qufTVuM0Q3tZw6lHDTOVG08+tP
dr8qSbMtw7PGFxN79fHLBxejjO4IrM9lapjWpxEF+11x7r+wM+0xRZQ8sNFYG46a
PfIaty4BGbL0I2DQ2y8I57iBCAy69eht59NLMm27fRWGJIWCuBIjlpfzET1j2HLX
UIh5bTBNzqaN039WH49HczGE3mQKVEJZc/efk3HaVd0a1Sjzyn0QY+N1jtZN3jTR
buDWA1AknkX1LX/0tUhuS3/7C3ejHxjw4Dk1ZLo5/QKBgQDIWvqFn0+IKRSu6Ua2
hDsufIHHUNLelbfLUMmFthxabcUn4zlvIscJO00Tq/ezopSRRvbGiqnxjv/mYxuc
vOUBeZtlus0Q9RTACBtw9TGoNTmQbEunJ2FOSlqbQxkBBAjgGEppRPt30iGj/VjA
hCATq2MYOa/X4dVR51BqQAFIEwKBgQDBSIfTFKC/hDk6FKZlgwvupWYJyU9Rkyfs
tPErZFmzoKhPkQ3YORo2oeAYmVUbS9I2iIYpYpYQJHX8jMuCbCz4ONxTCuSIXYQY
UcUq4PglCKp31xBAE6TN8SvhfME9/MvuDssnQinAHuF0GDAhF646T3LLS1not6Vs
zv7brwSoGwKBgQC88v/8cGfi80ssQZeMnVvq1UTXIeQcQnoY5lGHJl3K8mbS3TnX
E6c9j417Fdz+rj8KWzBzwWXQB5pSPflWcdZO886Xu/mVGmy9RWgLuVFhXwCwsVEP
jNX5ramRb0/vY0yzenUCninBsIxFSbIfrPtLUYCc4hpxr+sr2Mg/y6jpvQKBgBez
MRRs3xkcuXepuI2R+BCXL1/b02IJTUf1F+1eLLGd7YV0H+J3fgNc7gGWK51hOrF9
JBZHBGeOUPlaukmPwiPdtQZpu4QNE3l37VlIpKTF30E6mb+BqR+nht3rUjarnMXg
AoEZ18y6/KIjpSMpqC92Nnk/EBM9EYe6Cf4eA9ApAoGAeqEUg46UTlJySkBKURGp
Is3v1kkf5I0X8DnOhwb+HPxNaiEdmO7ckm8+tPVgppLcG0+tMdLjigFQiDUQk2y3
WjyxP5ZvXu7U96jaJRI8PFMoE06WeVYcdIzrID2HvqH+w0UQJFrLJ/0Mn4stFAEz
XKZBokBGnjFnTnKcs7nv/O8=
-----END PRIVATE KEY-----";

    #[test]
    fn test_enc_string_rsa2048_oaep_sha256_b64() {
        let key_pair = PrivateKey::from_pem(RSA_PRIVATE_KEY).unwrap();
        let enc_str: &str = "3.SUx5gWrgmAKs/S1BoQrqOmx2Hl5fPVBVHokW17Flvm4TpBnJJRkfoitp7Jc4dfazPYjWGlckJz6X+qe+/AWilS1mxtzS0PmDy7tS5xP0GRlB39dstCd5jDw1wPmTbXiLcQ5VTvzpRAfRMEYVveTsEvVTByvEYAGSn4TnCsUDykyhRbD0YcJ4r1KHLs1b3BCBy2M1Gl5nmwckH08CAXaf8VfuBFStAGRKueovqp4euneQla+4G4fXdVvb8qKPnu0iVuALIE6nUNmeOiA3xN3d+akMxbbGxrQ1Ca4TYWjHVdj9C6abngQHkjKNYQwGUXrYo160hP4LIHn/huK6bZe5dQ==";
        let enc_string: UnsignedSharedKey = enc_str.parse().unwrap();

        let test_key = SymmetricCryptoKey::generate_seeded_for_unit_tests("test");
        assert_eq!(enc_string.enc_type(), Some(3));

        #[expect(deprecated)]
        let res = enc_string.decapsulate_key_unsigned(&key_pair).unwrap();
        assert_eq!(res, test_key);
    }

    #[test]
    fn test_enc_string_rsa2048_oaep_sha1_b64() {
        let private_key = PrivateKey::from_pem(RSA_PRIVATE_KEY).unwrap();
        let enc_str: &str = "4.DMD1D5r6BsDDd7C/FE1eZbMCKrmryvAsCKj6+bO54gJNUxisOI7SDcpPLRXf+JdhqY15pT+wimQ5cD9C+6OQ6s71LFQHewXPU29l9Pa1JxGeiKqp37KLYf+1IS6UB2K3ANN35C52ZUHh2TlzIS5RuntxnpCw7APbcfpcnmIdLPJBtuj/xbFd6eBwnI3GSe5qdS6/Ixdd0dgsZcpz3gHJBKmIlSo0YN60SweDq3kTJwox9xSqdCueIDg5U4khc7RhjYx8b33HXaNJj3DwgIH8iLj+lqpDekogr630OhHG3XRpvl4QzYO45bmHb8wAh67Dj70nsZcVg6bAEFHdSFohww==";
        let enc_string: UnsignedSharedKey = enc_str.parse().unwrap();

        let test_key = SymmetricCryptoKey::generate_seeded_for_unit_tests("test");
        assert_eq!(enc_string.enc_type(), Some(4));

        #[expect(deprecated)]
        let res = enc_string.decapsulate_key_unsigned(&private_key).unwrap();
        assert_eq!(res, test_key);
    }

    #[test]
    fn test_enc_string_rsa2048_oaep_sha1_hmac_sha256_b64() {
        let private_key = PrivateKey::from_pem(RSA_PRIVATE_KEY).unwrap();
        let enc_str: &str = "6.DMD1D5r6BsDDd7C/FE1eZbMCKrmryvAsCKj6+bO54gJNUxisOI7SDcpPLRXf+JdhqY15pT+wimQ5cD9C+6OQ6s71LFQHewXPU29l9Pa1JxGeiKqp37KLYf+1IS6UB2K3ANN35C52ZUHh2TlzIS5RuntxnpCw7APbcfpcnmIdLPJBtuj/xbFd6eBwnI3GSe5qdS6/Ixdd0dgsZcpz3gHJBKmIlSo0YN60SweDq3kTJwox9xSqdCueIDg5U4khc7RhjYx8b33HXaNJj3DwgIH8iLj+lqpDekogr630OhHG3XRpvl4QzYO45bmHb8wAh67Dj70nsZcVg6bAEFHdSFohww==|AA==";
        let enc_string: UnsignedSharedKey = enc_str.parse().unwrap();

        let test_key: SymmetricCryptoKey =
            SymmetricCryptoKey::generate_seeded_for_unit_tests("test");
        assert_eq!(enc_string.enc_type(), Some(6));

        #[expect(deprecated)]
        let res = enc_string.decapsulate_key_unsigned(&private_key).unwrap();
        assert_eq!(res.to_base64(), test_key.to_base64());
    }

    #[test]
    fn test_enc_string_serialization() {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Test {
            key: UnsignedSharedKey,
        }

        let cipher = "6.ThnNc67nNr7GELyuhGGfsXNP2zJnNqhrIsjntEQ27r2qmn8vwdHbTbfO0cwt6YgSibDN0PjiCZ1O3Wb/IFq+vwvyRwFqF9145wBF8CQCbkhV+M0XvO99kh0daovtt120Nve/5ETI5PbPag9VdalKRQWZypJaqQHm5TAQVf4F5wtLlCLMBkzqTk+wkFe7BPMTGn07T+O3eJbTxXvyMZewQ7icJF0MZVA7VyWX9qElmZ89FCKowbf1BMr5pbcQ+0KdXcSVW3to43VkTp7k7COwsuH3M/i1AuVP5YN8ixjyRpvaeGqX/ap2nCHK2Wj5VxgCGT7XEls6ZknnAp9nB9qVjQ==|s3ntw5H/KKD/qsS0lUghTHl5Sm9j6m7YEdNHf0OeAFQ=";
        let serialized = format!("{{\"key\":\"{cipher}\"}}");

        let t = serde_json::from_str::<Test>(&serialized).unwrap();
        assert_eq!(t.key.enc_type(), Some(6));
        assert_eq!(t.key.to_string(), cipher);
        assert_eq!(serde_json::to_string(&t).unwrap(), serialized);
    }

    #[test]
    fn test_from_str_invalid() {
        let enc_str = "7.ABC";
        let enc_string: Result<UnsignedSharedKey, _> = enc_str.parse();

        let err = enc_string.unwrap_err();
        assert_eq!(
            err.to_string(),
            "EncString error, Invalid asymmetric type, got type 7 with 1 parts"
        );
    }

    #[test]
    fn test_debug_format() {
        let enc_str: &str = "4.ZheRb3PCfAunyFdQYPfyrFqpuvmln9H9w5nDjt88i5A7ug1XE0LJdQHCIYJl0YOZ1gCOGkhFu/CRY2StiLmT3iRKrrVBbC1+qRMjNNyDvRcFi91LWsmRXhONVSPjywzrJJXglsztDqGkLO93dKXNhuKpcmtBLsvgkphk/aFvxbaOvJ/FHdK/iV0dMGNhc/9tbys8laTdwBlI5xIChpRcrfH+XpSFM88+Bu03uK67N9G6eU1UmET+pISJwJvMuIDMqH+qkT7OOzgL3t6I0H2LDj+CnsumnQmDsvQzDiNfTR0IgjpoE9YH2LvPXVP2wVUkiTwXD9cG/E7XeoiduHyHjw==";
        let enc_string: UnsignedSharedKey = enc_str.parse().unwrap();

        let debug_string = format!("{enc_string:?}");
        assert_eq!(debug_string, "UnsignedSharedKey");
    }

    mod cose_encrypt {
        use bitwarden_encoding::B64;
        use coset::{CborSerializable, CoseEncrypt, TaggedCborSerializable};

        use crate::{
            ContentFormat, CryptoError, KeyStore, PublicKeyEncryptionAlgorithm, SymmetricCryptoKey,
            SymmetricKeyAlgorithm, UnsignedSharedKey, UnsignedSharedKeyNamespace,
            cose::{CONTAINED_KEY_ID, SAFE_CONTENT_NAMESPACE, SAFE_OBJECT_NAMESPACE},
            store::KeyStoreContext,
            traits::tests::{TestIds, TestPrivateKey, TestSymmKey},
        };

        const NAMESPACE: UnsignedSharedKeyNamespace = UnsignedSharedKeyNamespace::ExampleNamespace;

        struct Fixture {
            store: KeyStore<TestIds>,
        }

        impl Fixture {
            fn new() -> Self {
                let store = KeyStore::<TestIds>::default();
                {
                    let mut ctx = store.context_mut();
                    let private_key =
                        ctx.make_private_key(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);
                    ctx.persist_private_key(private_key, TestPrivateKey::A(0))
                        .unwrap();
                    let other_key =
                        ctx.make_private_key(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);
                    ctx.persist_private_key(other_key, TestPrivateKey::A(1))
                        .unwrap();
                    let rsa_key = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
                    ctx.persist_private_key(rsa_key, TestPrivateKey::B).unwrap();
                    for (id, algorithm) in [
                        (TestSymmKey::A(0), SymmetricKeyAlgorithm::Aes256CbcHmac),
                        (TestSymmKey::A(1), SymmetricKeyAlgorithm::XAes256Gcm),
                    ] {
                        let key = ctx.make_symmetric_key(algorithm);
                        ctx.persist_symmetric_key(key, id).unwrap();
                    }
                }
                Self { store }
            }

            fn encapsulate(&self, key: TestSymmKey) -> UnsignedSharedKey {
                let ctx = self.store.context();
                let public_key = ctx.get_public_key(TestPrivateKey::A(0)).unwrap();
                UnsignedSharedKey::encapsulate(key, &public_key, NAMESPACE, &ctx).unwrap()
            }

            fn decapsulate(
                &self,
                shared_key: &UnsignedSharedKey,
                private_key: TestPrivateKey,
                namespace: UnsignedSharedKeyNamespace,
            ) -> Result<(), CryptoError> {
                let mut ctx = self.store.context_mut();
                let key = shared_key.decapsulate(private_key, namespace, &mut ctx)?;
                ctx.assert_symmetric_keys_equal(key, TestSymmKey::A(0));
                Ok(())
            }

            fn ctx(&self) -> KeyStoreContext<'_, TestIds> {
                self.store.context()
            }
        }

        fn cose_bytes(shared_key: &UnsignedSharedKey) -> Vec<u8> {
            let UnsignedSharedKey::CoseEncrypt { data } = shared_key else {
                panic!("COSE variant");
            };
            data.clone()
        }

        /// Decodes, mutates, and re-encodes the COSE_Encrypt, returning its string form.
        fn mutate(
            shared_key: &UnsignedSharedKey,
            mutation: impl FnOnce(&mut CoseEncrypt),
        ) -> String {
            let mut cose_encrypt = CoseEncrypt::from_tagged_slice(&cose_bytes(shared_key)).unwrap();
            mutation(&mut cose_encrypt);
            for protected in std::iter::once(&mut cose_encrypt.protected).chain(
                cose_encrypt
                    .recipients
                    .iter_mut()
                    .map(|recipient| &mut recipient.protected),
            ) {
                protected.original_data = None;
            }
            B64::from(cose_encrypt.to_tagged_vec().unwrap().as_slice()).to_string()
        }

        fn kem_ciphertext(cose_encrypt: &mut CoseEncrypt) -> &mut Vec<u8> {
            let ciborium::Value::Bytes(ek) = &mut cose_encrypt.recipients[0].unprotected.rest[0].1
            else {
                panic!("KEM ciphertext is a byte string");
            };
            ek
        }

        fn set_int(header: &mut coset::Header, label: i64, value: i64) {
            header
                .rest
                .iter_mut()
                .find(|(existing, _)| existing == &coset::Label::Int(label))
                .expect("label present")
                .1 = ciborium::Value::from(value);
        }

        #[test]
        fn round_trips_through_string() {
            let fixture = Fixture::new();
            let shared_key = fixture.encapsulate(TestSymmKey::A(0));

            let serialized = shared_key.to_string();
            assert!(!serialized.contains('.'));

            let parsed: UnsignedSharedKey = serialized.parse().unwrap();
            assert_eq!(parsed, shared_key);
            fixture
                .decapsulate(&parsed, TestPrivateKey::A(0), NAMESPACE)
                .unwrap();
        }

        #[test]
        fn round_trips_cose_contained_key() {
            let fixture = Fixture::new();
            let shared_key = fixture.encapsulate(TestSymmKey::A(1));

            let mut ctx = fixture.store.context_mut();
            let key = shared_key
                .decapsulate(TestPrivateKey::A(0), NAMESPACE, &mut ctx)
                .unwrap();
            ctx.assert_symmetric_keys_equal(key, TestSymmKey::A(1));
        }

        #[test]
        fn exposes_key_ids() {
            let fixture = Fixture::new();
            let ctx = fixture.ctx();
            let public_key = ctx.get_public_key(TestPrivateKey::A(0)).unwrap();

            for key in [TestSymmKey::A(0), TestSymmKey::A(1)] {
                let shared_key = fixture.encapsulate(key);
                #[expect(deprecated)]
                let contained = ctx.dangerous_get_symmetric_key(key).unwrap().key_id();

                assert_eq!(
                    shared_key.encrypted_by_key_id().unwrap(),
                    public_key.key_id()
                );
                assert_eq!(shared_key.contained_key_id().unwrap(), contained);
                assert!(contained.is_some());
            }
        }

        #[test]
        fn rejects_aes256_cbc_key() {
            let fixture = Fixture::new();
            let mut ctx = fixture.store.context_mut();
            let key = SymmetricCryptoKey::Aes256CbcKey(crate::Aes256CbcKey {
                enc_key: Box::pin([0u8; 32].into()),
            });
            ctx.set_symmetric_key_internal(TestSymmKey::A(2), key)
                .unwrap();
            let public_key = ctx.get_public_key(TestPrivateKey::A(0)).unwrap();

            let result =
                UnsignedSharedKey::encapsulate(TestSymmKey::A(2), &public_key, NAMESPACE, &ctx);

            assert!(matches!(result, Err(CryptoError::WrongKeyType)));
        }

        #[test]
        fn rejects_missing_contained_key_id() {
            let fixture = Fixture::new();
            let shared_key = fixture.encapsulate(TestSymmKey::A(0));

            let without_key_id = mutate(&shared_key, |c| {
                c.protected
                    .header
                    .rest
                    .retain(|(label, _)| label != &coset::Label::Int(CONTAINED_KEY_ID));
            });

            assert!(without_key_id.parse::<UnsignedSharedKey>().is_err());
        }

        #[test]
        fn rejects_wrong_namespace() {
            let fixture = Fixture::new();
            let shared_key = fixture.encapsulate(TestSymmKey::A(0));

            assert!(
                fixture
                    .decapsulate(
                        &shared_key,
                        TestPrivateKey::A(0),
                        UnsignedSharedKeyNamespace::ExampleNamespace2
                    )
                    .is_err()
            );
        }

        #[test]
        fn encodes_cbc_hmac_key_as_cose_key() {
            let fixture = Fixture::new();
            let shared_key = fixture.encapsulate(TestSymmKey::A(0));
            let cose_encrypt = CoseEncrypt::from_tagged_slice(&cose_bytes(&shared_key)).unwrap();

            assert_eq!(
                cose_encrypt.protected.header.content_type,
                coset::HeaderBuilder::from(ContentFormat::CoseKey)
                    .build()
                    .content_type
            );
        }

        #[test]
        fn rejects_legacy_key_content() {
            let fixture = Fixture::new();
            let shared_key = fixture.encapsulate(TestSymmKey::A(0));

            let legacy = mutate(&shared_key, |c| {
                c.protected.header.content_type =
                    coset::HeaderBuilder::from(ContentFormat::BitwardenLegacyKey)
                        .build()
                        .content_type;
            });

            assert!(legacy.parse::<UnsignedSharedKey>().is_err());
        }

        #[test]
        fn rejects_other_private_keys() {
            let fixture = Fixture::new();
            let shared_key = fixture.encapsulate(TestSymmKey::A(0));

            for private_key in [TestPrivateKey::A(1), TestPrivateKey::B] {
                assert!(
                    fixture
                        .decapsulate(&shared_key, private_key, NAMESPACE)
                        .is_err()
                );
            }
        }

        #[test]
        fn rejects_tampering() {
            let fixture = Fixture::new();
            let shared_key = fixture.encapsulate(TestSymmKey::A(0));

            let other_namespace = UnsignedSharedKeyNamespace::ExampleNamespace2 as i64;
            let tampered = [
                // Content ciphertext
                mutate(&shared_key, |c| c.ciphertext.as_mut().unwrap()[0] ^= 1),
                // Nonce
                mutate(&shared_key, |c| c.unprotected.iv[0] ^= 1),
                // Content namespace, authenticated as AEAD associated data
                mutate(&shared_key, |c| {
                    set_int(
                        &mut c.protected.header,
                        SAFE_CONTENT_NAMESPACE,
                        other_namespace,
                    )
                }),
                // KEM ciphertext
                mutate(&shared_key, |c| kem_ciphertext(c)[0] ^= 1),
                // Recipient key ID
                mutate(&shared_key, |c| {
                    c.recipients[0].protected.header.key_id[0] ^= 1
                }),
            ];

            for tampered in tampered {
                let parsed: UnsignedSharedKey = tampered.parse().unwrap();
                for namespace in [NAMESPACE, UnsignedSharedKeyNamespace::ExampleNamespace2] {
                    assert!(
                        fixture
                            .decapsulate(&parsed, TestPrivateKey::A(0), namespace)
                            .is_err()
                    );
                }
            }
        }

        #[test]
        fn rejects_malformed_structure() {
            let fixture = Fixture::new();
            let shared_key = fixture.encapsulate(TestSymmKey::A(0));
            let valid = cose_bytes(&shared_key);

            // Re-encoding without changes stays valid.
            assert!(
                mutate(&shared_key, |_| {})
                    .parse::<UnsignedSharedKey>()
                    .is_ok()
            );

            let mut trailing = valid.clone();
            trailing.push(0);
            let untagged = CoseEncrypt::from_tagged_slice(&valid)
                .unwrap()
                .to_vec()
                .unwrap();

            let malformed = [
                B64::from(trailing.as_slice()).to_string(),
                B64::from(untagged.as_slice()).to_string(),
                mutate(&shared_key, |c| c.recipients.push(c.recipients[0].clone())),
                mutate(&shared_key, |c| c.recipients.clear()),
                mutate(&shared_key, |c| {
                    c.recipients[0].ciphertext = Some(vec![0; 40])
                }),
                mutate(&shared_key, |c| c.unprotected.iv.truncate(11)),
                mutate(&shared_key, |c| c.ciphertext = None),
                mutate(&shared_key, |c| {
                    c.protected.header.alg =
                        Some(coset::Algorithm::Assigned(coset::iana::Algorithm::A128GCM))
                }),
                mutate(&shared_key, |c| {
                    c.recipients[0].protected.header.alg =
                        Some(coset::Algorithm::PrivateUse(-72999))
                }),
                mutate(&shared_key, |c| {
                    c.recipients[0].protected.header.key_id.truncate(15)
                }),
                mutate(&shared_key, |c| {
                    c.protected
                        .header
                        .rest
                        .retain(|(label, _)| label != &coset::Label::Int(SAFE_OBJECT_NAMESPACE))
                }),
                mutate(&shared_key, |c| {
                    set_int(&mut c.protected.header, SAFE_OBJECT_NAMESPACE, 3)
                }),
                mutate(&shared_key, |c| {
                    c.protected
                        .header
                        .rest
                        .retain(|(label, _)| label != &coset::Label::Int(SAFE_CONTENT_NAMESPACE))
                }),
                mutate(&shared_key, |c| {
                    c.protected
                        .header
                        .rest
                        .push((coset::Label::Int(-99999), ciborium::Value::from(0)))
                }),
                mutate(&shared_key, |c| c.protected.header.key_id = vec![0; 16]),
                mutate(&shared_key, |c| {
                    c.recipients[0].unprotected.key_id = vec![0; 16]
                }),
                mutate(&shared_key, |c| {
                    kem_ciphertext(c).pop();
                }),
            ];

            for (i, malformed) in malformed.iter().enumerate() {
                assert!(
                    malformed.parse::<UnsignedSharedKey>().is_err(),
                    "case {i} parsed"
                );
            }
        }

        #[test]
        fn rejects_non_canonical_protected_header() {
            let fixture = Fixture::new();
            let shared_key = fixture.encapsulate(TestSymmKey::A(0));

            // Re-encode the recipient protected header map with indefinite length.
            let mut cose_encrypt =
                CoseEncrypt::from_tagged_slice(&cose_bytes(&shared_key)).unwrap();
            let protected = cose_encrypt.recipients[0]
                .protected
                .original_data
                .clone()
                .unwrap();
            let mut indefinite = vec![0xbf];
            indefinite.extend_from_slice(&protected[1..]);
            indefinite.push(0xff);
            cose_encrypt.recipients[0].protected.original_data = Some(indefinite);

            let encoded = B64::from(cose_encrypt.to_tagged_vec().unwrap().as_slice()).to_string();
            assert!(encoded.parse::<UnsignedSharedKey>().is_err());
        }

        #[test]
        fn debug_hides_contents() {
            let shared_key = Fixture::new().encapsulate(TestSymmKey::A(0));
            assert_eq!(format!("{shared_key:?}"), "UnsignedSharedKey");
        }
    }

    #[test]
    fn test_json_schema() {
        let schema = schema_for!(UnsignedSharedKey);

        assert_eq!(
            serde_json::to_string(&schema).unwrap(),
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","title":"UnsignedSharedKey","type":"string"}"#
        );
    }
}
