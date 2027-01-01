use std::{fmt::Display, str::FromStr};

use bitwarden_crypto_primitives::rsa::PublicKey as RsaPublicKey;
use bitwarden_encoding::{B64, FromStrVisitor};
use ciborium::{Value, value::Integer};
use coset::iana::{AkpKeyParameter, EnumI64, KeyParameter, KeyType, RsaKeyParameter};
use serde::{Deserialize, Serialize};

use super::{KeyEncoding, PublicKeyEncryptionAlgorithm};
use crate::{
    CoseKeyBytes, CoseKeyThumbprint, Decryptable, EncString, KeyId, KeySlotIds, KeyStoreContext,
    PrimitiveEncryptable, SpkiPublicKeyBytes,
    cose::{
        ALG_MLKEM1024_P384, CoseKeyThumbprintExt, composite_kem_key::CompositeKemCosePublicKey,
        thumbprint_from_required_params,
    },
    error::{CryptoError, Result},
    hazmat::composite_kem::{CompositeEncapsulationKey, MlKem1024EcdhP384},
};

#[cfg(feature = "wasm")]
#[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
const TS_CUSTOM_TYPES: &'static str = r#"
export type PublicKey = Tagged<string, "PublicKey">;
"#;

bitwarden_ffi::impl_wire_string!(
    PublicKey,
    parse = |wire: String| {
        let bytes: Vec<u8> = wire
            .parse::<bitwarden_encoding::B64>()
            .map_err(|err| err.to_string())?
            .into();
        PublicKey::from_encoded(&bytes).map_err(|err| err.to_string())
    },
);

/// Serialized public key, typed by its format.
enum EncodedPublicKey {
    /// SubjectPublicKeyInfo DER, for RSA.
    Spki(SpkiPublicKeyBytes),
    /// COSE_Key, for composite ML-KEM.
    CoseKey(CoseKeyBytes),
}

/// A [RotateableKeySet](crate::RotateableKeySet) encrypts its public key, so that the server cannot
/// overwrite the key that the key set unlocks.
impl<Ids: KeySlotIds> PrimitiveEncryptable<Ids, Ids::Symmetric, EncString> for PublicKey {
    fn encrypt(&self, ctx: &mut KeyStoreContext<Ids>, key: Ids::Symmetric) -> Result<EncString> {
        match self.to_typed_encoded()? {
            EncodedPublicKey::Spki(bytes) => bytes.encrypt(ctx, key),
            EncodedPublicKey::CoseKey(bytes) => bytes.encrypt(ctx, key),
        }
    }
}

impl<Ids: KeySlotIds> Decryptable<Ids, Ids::Symmetric, PublicKey> for EncString {
    #[bitwarden_logging::instrument(err, level = "debug")]
    fn decrypt(&self, ctx: &mut KeyStoreContext<Ids>, key: Ids::Symmetric) -> Result<PublicKey> {
        let encoded: Vec<u8> = self.decrypt(ctx, key)?;
        PublicKey::from_encoded(&encoded)
    }
}

#[derive(Clone, PartialEq)]
pub(crate) enum RawPublicKey {
    RsaOaepSha1(RsaPublicKey),
    MlKem1024EcdhP384(Box<CompositeEncapsulationKey<MlKem1024EcdhP384>>),
}

/// Public key of a key pair used in a public key encryption scheme. It is used for
/// encrypting data.
#[derive(Clone, PartialEq)]
pub struct PublicKey {
    key_id: KeyId,
    pub(super) inner: RawPublicKey,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key_suffix = match &self.inner {
            RawPublicKey::RsaOaepSha1(_) => "RsaOaepSha1",
            RawPublicKey::MlKem1024EcdhP384 { .. } => "MlKem1024EcdhP384",
        };
        let mut debug_struct = f.debug_struct(format!("PublicKey::{}", key_suffix).as_str());
        if let Ok(encoded) = self.to_encoded() {
            debug_struct.field("key", &hex::encode(encoded));
        }
        debug_struct.finish()
    }
}

impl PublicKey {
    pub(crate) fn inner(&self) -> &RawPublicKey {
        &self.inner
    }

    /// Build a public key from the SubjectPublicKeyInfo DER.
    #[bitwarden_logging::instrument(err)]
    pub fn from_der(der: &SpkiPublicKeyBytes) -> Result<Self> {
        Ok(PublicKey::from(
            RsaPublicKey::from_spki_der(der.as_ref()).map_err(|_| CryptoError::InvalidKey)?,
        ))
    }

    /// Makes a SubjectPublicKeyInfo DER serialized version of the public key.
    #[bitwarden_logging::instrument(err)]
    pub fn to_der(&self) -> Result<SpkiPublicKeyBytes> {
        match &self.inner {
            RawPublicKey::RsaOaepSha1(public_key) => Ok(public_key
                .to_spki_der()
                .map_err(|_| CryptoError::InvalidKey)?
                .into()),
            RawPublicKey::MlKem1024EcdhP384 { .. } => Err(CryptoError::InvalidKey),
        }
    }

    /// Parses a public key from a DER or a COSE_Key. Which key type it is, is decided based on
    /// the first byte(s).
    #[bitwarden_logging::instrument(err)]
    pub fn from_encoded(bytes: &[u8]) -> Result<Self> {
        match KeyEncoding::detect(bytes)? {
            KeyEncoding::Der => Self::from_der(&SpkiPublicKeyBytes::from(bytes)),
            KeyEncoding::CoseKey => {
                let cose_key = CompositeKemCosePublicKey::decode(bytes)?;
                let key = CompositeEncapsulationKey::from_bytes(&cose_key.public)?;
                Ok(PublicKey::from((cose_key.key_id, key)))
            }
        }
    }

    /// Serializes the public key: SubjectPublicKeyInfo DER for RSA, COSE_Key for composite
    /// ML-KEM.
    pub fn to_encoded(&self) -> Result<Vec<u8>> {
        match &self.inner {
            RawPublicKey::RsaOaepSha1(_) => Ok(self.to_der()?.to_vec()),
            RawPublicKey::MlKem1024EcdhP384(key) => Ok(CompositeKemCosePublicKey {
                key_id: self.key_id.clone(),
                public: key.to_bytes().to_vec(),
            }
            .encode()),
        }
    }

    /// Serializes the public key, typed by its format.
    fn to_typed_encoded(&self) -> Result<EncodedPublicKey> {
        match &self.inner {
            RawPublicKey::RsaOaepSha1(_) => Ok(EncodedPublicKey::Spki(self.to_der()?)),
            RawPublicKey::MlKem1024EcdhP384(_) => Ok(EncodedPublicKey::CoseKey(
                CoseKeyBytes::from(self.to_encoded()?),
            )),
        }
    }

    /// Returns the public key encryption scheme of the key.
    pub fn algorithm(&self) -> PublicKeyEncryptionAlgorithm {
        match &self.inner {
            RawPublicKey::RsaOaepSha1(_) => PublicKeyEncryptionAlgorithm::RsaOaepSha1,
            RawPublicKey::MlKem1024EcdhP384(_) => PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384,
        }
    }

    /// Returns the key ID.
    pub fn key_id(&self) -> KeyId {
        self.key_id.clone()
    }
}

impl From<RsaPublicKey> for PublicKey {
    fn from(key: RsaPublicKey) -> Self {
        let inner = RawPublicKey::RsaOaepSha1(key);
        Self {
            key_id: inner.thumbprint().to_key_id(),
            inner,
        }
    }
}

impl From<(KeyId, CompositeEncapsulationKey<MlKem1024EcdhP384>)> for PublicKey {
    fn from((key_id, key): (KeyId, CompositeEncapsulationKey<MlKem1024EcdhP384>)) -> Self {
        Self {
            key_id,
            inner: RawPublicKey::MlKem1024EcdhP384(Box::new(key)),
        }
    }
}

impl CoseKeyThumbprintExt for PublicKey {
    fn thumbprint(&self) -> Result<CoseKeyThumbprint> {
        Ok(self.inner.thumbprint())
    }
}

impl RawPublicKey {
    /// Computes the [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679) thumbprint of the key.
    fn thumbprint(&self) -> CoseKeyThumbprint {
        match self {
            RawPublicKey::RsaOaepSha1(key) => thumbprint_from_required_params(vec![
                (
                    KeyParameter::Kty.to_i64(),
                    Value::Integer(Integer::from(KeyType::RSA.to_i64())),
                ),
                // Per RFC 8230, `n` and `e` are unsigned big-endian byte strings with no leading
                // zero or sign byte; `modulus` and `exponent` return exactly this minimal form.
                (RsaKeyParameter::N.to_i64(), Value::Bytes(key.modulus())),
                (RsaKeyParameter::E.to_i64(), Value::Bytes(key.exponent())),
            ]),
            // https://datatracker.ietf.org/doc/rfc9964/
            RawPublicKey::MlKem1024EcdhP384(key) => thumbprint_from_required_params(vec![
                (
                    KeyParameter::Kty.to_i64(),
                    Value::Integer(Integer::from(KeyType::AKP.to_i64())),
                ),
                (
                    KeyParameter::Alg.to_i64(),
                    Value::Integer(Integer::from(ALG_MLKEM1024_P384)),
                ),
                (AkpKeyParameter::Pub.to_i64(), Value::Bytes(key.to_bytes())),
            ]),
        }
    }
}

impl FromStr for PublicKey {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes: Vec<u8> = s.parse::<B64>().map_err(|_| ())?.into();
        Self::from_encoded(&bytes).map_err(|_| ())
    }
}

impl Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.to_encoded() {
            Ok(encoded) => write!(f, "{}", B64::from(encoded.as_slice())),
            Err(_) => write!(f, "[INVALID PUBLIC KEY]"),
        }
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_str(FromStrVisitor::new())
    }
}

impl Serialize for PublicKey {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let encoded = self.to_encoded().map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&B64::from(encoded.as_slice()).to_string())
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_encoding::B64;

    use crate::{
        Decryptable, KeyStore, PrimitiveEncryptable, PrivateKey, PublicKey,
        PublicKeyEncryptionAlgorithm, SymmetricKeyAlgorithm, traits::tests::TestIds,
    };

    #[test]
    fn test_encrypt_decrypt() {
        let store: KeyStore<TestIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        for key_algorithm in [
            SymmetricKeyAlgorithm::Aes256CbcHmac,
            SymmetricKeyAlgorithm::XAes256Gcm,
        ] {
            let key = ctx.make_symmetric_key(key_algorithm);
            for algorithm in [
                PublicKeyEncryptionAlgorithm::RsaOaepSha1,
                PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384,
            ] {
                let public_key = PrivateKey::make(algorithm).to_public_key();

                let encrypted = public_key.encrypt(&mut ctx, key).unwrap();

                let decrypted: PublicKey = encrypted.decrypt(&mut ctx, key).unwrap();
                assert_eq!(decrypted, public_key);
            }
        }
    }

    #[test]
    fn test_algorithm() {
        let rsa = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1).to_public_key();
        assert_eq!(rsa.algorithm(), PublicKeyEncryptionAlgorithm::RsaOaepSha1);

        let composite =
            PrivateKey::make(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384).to_public_key();
        assert_eq!(
            composite.algorithm(),
            PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384
        );
    }

    #[test]
    fn test_asymmetric_public_crypto_key_from_str() {
        let public_key_b64 = concat!(
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArvcXfr5pCD6KhzXo7BWc",
            "5Hdcbgp9U6hk0+wDYQBJ2yP8mlbd3GiN9JMFAtliE6BaTYLuxI9Mdk7XmDoKy63X",
            "AuI8tUon5imL/792Wca3f3qrbZh9pOfPKWp7HkcByty1ZO8QPlEYUP24y4DzOfVd",
            "LkdZfs9X5qKHiTxc+VklzTm3PSap4eORTQ/lP1GB10y0qJk5+44GRcSQSr3ku6ui",
            "2re8AJ2GQhdnZz5oWaCb/kij5bQPBwBrIEBlgRdaeasVdR6wFJPJAQZxtqWo9MPK",
            "eVDOkaQ3Qrryh+49S4rln3592/WeHYM5hO47DJr86ELcqcyCmksYas7xTqHfVfHS",
            "XQIDAQAB",
        );

        // Test FromStr
        let parsed_key: PublicKey = public_key_b64.parse().expect("should parse");

        // Verify the key can be converted back to DER and then to B64
        let der = parsed_key.to_der().expect("should convert to DER");
        let b64_str = B64::from(der.as_ref()).to_string();
        assert_eq!(b64_str, public_key_b64);
    }

    #[test]
    fn test_asymmetric_public_crypto_key_from_str_invalid() {
        // Invalid base64
        let result: Result<PublicKey, _> = "not-valid-base64!!!".parse();
        assert!(result.is_err());

        // Valid base64 but invalid key data
        let result: Result<PublicKey, _> = "aGVsbG8gd29ybGQ=".parse();
        assert!(result.is_err());
    }

    #[test]
    fn test_asymmetric_public_crypto_key_serialize_deserialize() {
        let public_key_b64 = concat!(
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArvcXfr5pCD6KhzXo7BWc",
            "5Hdcbgp9U6hk0+wDYQBJ2yP8mlbd3GiN9JMFAtliE6BaTYLuxI9Mdk7XmDoKy63X",
            "AuI8tUon5imL/792Wca3f3qrbZh9pOfPKWp7HkcByty1ZO8QPlEYUP24y4DzOfVd",
            "LkdZfs9X5qKHiTxc+VklzTm3PSap4eORTQ/lP1GB10y0qJk5+44GRcSQSr3ku6ui",
            "2re8AJ2GQhdnZz5oWaCb/kij5bQPBwBrIEBlgRdaeasVdR6wFJPJAQZxtqWo9MPK",
            "eVDOkaQ3Qrryh+49S4rln3592/WeHYM5hO47DJr86ELcqcyCmksYas7xTqHfVfHS",
            "XQIDAQAB",
        );

        // Parse the key
        let key: PublicKey = public_key_b64.parse().expect("should parse");

        // Serialize to JSON
        let serialized = serde_json::to_string(&key).expect("should serialize");
        assert_eq!(serialized, format!("\"{}\"", public_key_b64));

        // Deserialize from JSON
        let deserialized: PublicKey =
            serde_json::from_str(&serialized).expect("should deserialize");

        // Verify the keys are equal by comparing their DER representations
        assert_eq!(
            key.to_der().expect("should convert to DER"),
            deserialized.to_der().expect("should convert to DER")
        );
    }

    #[test]
    fn test_asymmetric_public_crypto_key_deserialize_invalid() {
        // Invalid base64
        let result: Result<PublicKey, _> = serde_json::from_str("\"not-valid-base64!!!\"");
        assert!(result.is_err());

        // Valid base64 but invalid key data
        let result: Result<PublicKey, _> = serde_json::from_str("\"aGVsbG8gd29ybGQ=\"");
        assert!(result.is_err());

        // Not a string
        let result: Result<PublicKey, _> = serde_json::from_str("123");
        assert!(result.is_err());
    }
}
