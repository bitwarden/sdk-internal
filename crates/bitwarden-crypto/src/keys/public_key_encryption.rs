use std::{fmt::Display, pin::Pin, str::FromStr};

use bitwarden_crypto_primitives::rsa::{
    KeySize, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey,
};
use bitwarden_encoding::{B64, FromStrVisitor};
use ciborium::{Value, value::Integer};
use coset::iana::{AkpKeyParameter, EnumI64, KeyParameter, KeyType, RsaKeyParameter};
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use zeroize::Zeroizing;

use super::{KeyId, key_encryptable::CryptoKey};
use crate::{
    CoseKeyThumbprint, Pkcs8PrivateKeyBytes, SpkiPublicKeyBytes,
    cose::{
        ALG_MLKEM1024_P384, CoseKeyThumbprintExt,
        composite_kem_key::{self, KeyPart},
        thumbprint_from_required_params,
    },
    error::{CryptoError, Result},
    hazmat::composite_kem::{
        CompositeDecapsulationKey, CompositeEncapsulationKey, CompositeKem, MlKem1024EcdhP384,
    },
    slow_crypto_span::{SlowCryptoOp, SlowCryptoSpan},
};

/// First byte of a DER SEQUENCE: SPKI public keys and PKCS#8 private keys.
const DER_SEQUENCE: u8 = 0x30;
/// First bytes of a definite-length CBOR map (major type 5): COSE_Key.
const CBOR_MAP: std::ops::RangeInclusive<u8> = 0xA0..=0xBF;

/// Encoding of a serialized key, identified by its first byte.
enum KeyEncoding {
    Der,
    CoseKey,
}

impl KeyEncoding {
    fn detect(bytes: &[u8]) -> Result<Self> {
        match bytes.first() {
            Some(&DER_SEQUENCE) => Ok(KeyEncoding::Der),
            Some(byte) if CBOR_MAP.contains(byte) => Ok(KeyEncoding::CoseKey),
            _ => Err(CryptoError::InvalidKey),
        }
    }
}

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

/// Algorithm / public key encryption scheme used for encryption/decryption.
#[derive(Debug, Serialize_repr, Deserialize_repr)]
#[repr(u8)]
pub enum PublicKeyEncryptionAlgorithm {
    /// RSA with OAEP padding and SHA-1 hashing.
    RsaOaepSha1 = 0,
    /// id-MLKEM1024-ECDH-P384-SHA3-256 composite KEM
    /// ([draft-ietf-lamps-pq-composite-kem-23](https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23)).
    MlKem1024EcdhP384 = 1,
}

#[derive(Clone, PartialEq)]
pub(crate) enum RawPublicKey {
    RsaOaepSha1(RsaPublicKey),
    MlKem1024EcdhP384 {
        key: Box<CompositeEncapsulationKey<MlKem1024EcdhP384>>,
        key_id: KeyId,
    },
}

/// Public key of a key pair used in a public key encryption scheme. It is used for
/// encrypting data.
#[derive(Clone, PartialEq)]
pub struct PublicKey {
    inner: RawPublicKey,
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
        Ok(PublicKey {
            inner: RawPublicKey::RsaOaepSha1(
                RsaPublicKey::from_spki_der(der.as_ref()).map_err(|_| CryptoError::InvalidKey)?,
            ),
        })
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

    /// Builds a public key from a SubjectPublicKeyInfo DER (first byte `0x30`) or a COSE_Key
    /// (first byte `0xA0`–`0xBF`).
    #[bitwarden_logging::instrument(err)]
    pub fn from_encoded(bytes: &[u8]) -> Result<Self> {
        match KeyEncoding::detect(bytes)? {
            KeyEncoding::Der => Self::from_der(&SpkiPublicKeyBytes::from(bytes)),
            KeyEncoding::CoseKey => {
                let cose_key = composite_kem_key::decode(bytes, KeyPart::Public)?;
                let key = CompositeEncapsulationKey::from_bytes(&cose_key.public)?;
                Ok(PublicKey {
                    inner: RawPublicKey::MlKem1024EcdhP384 {
                        key: Box::new(key),
                        key_id: cose_key.key_id,
                    },
                })
            }
        }
    }

    /// Serializes the public key: SubjectPublicKeyInfo DER for RSA, COSE_Key for composite
    /// ML-KEM.
    pub fn to_encoded(&self) -> Result<Vec<u8>> {
        match &self.inner {
            RawPublicKey::RsaOaepSha1(_) => Ok(self.to_der()?.to_vec()),
            RawPublicKey::MlKem1024EcdhP384 { key, key_id } => {
                Ok(composite_kem_key::encode(key_id, &key.to_bytes(), None).to_vec())
            }
        }
    }

    /// Returns the key ID. RSA keys have none.
    pub fn key_id(&self) -> Option<KeyId> {
        match &self.inner {
            RawPublicKey::RsaOaepSha1(_) => None,
            RawPublicKey::MlKem1024EcdhP384 { key_id, .. } => Some(key_id.clone()),
        }
    }
}

impl CoseKeyThumbprintExt for PublicKey {
    fn thumbprint(&self) -> Result<CoseKeyThumbprint> {
        let params = match &self.inner {
            RawPublicKey::RsaOaepSha1(key) => vec![
                (
                    KeyParameter::Kty.to_i64(),
                    Value::Integer(Integer::from(KeyType::RSA.to_i64())),
                ),
                // Per RFC 8230, `n` and `e` are unsigned big-endian byte strings with no leading
                // zero or sign byte; `modulus` and `exponent` return exactly this minimal form.
                (RsaKeyParameter::N.to_i64(), Value::Bytes(key.modulus())),
                (RsaKeyParameter::E.to_i64(), Value::Bytes(key.exponent())),
            ],
            // https://datatracker.ietf.org/doc/rfc9964/
            RawPublicKey::MlKem1024EcdhP384 { key, .. } => vec![
                (
                    KeyParameter::Kty.to_i64(),
                    Value::Integer(Integer::from(KeyType::AKP.to_i64())),
                ),
                (
                    KeyParameter::Alg.to_i64(),
                    Value::Integer(Integer::from(ALG_MLKEM1024_P384)),
                ),
                (AkpKeyParameter::Pub.to_i64(), Value::Bytes(key.to_bytes())),
            ],
        };
        Ok(thumbprint_from_required_params(params))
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

#[derive(Clone)]
pub(crate) enum RawPrivateKey {
    // RsaPrivateKey is not a Copy type so this isn't completely necessary, but
    // to keep the compiler from making stack copies when moving this struct around,
    // we use a Box to keep the values on the heap. We also pin the box to make sure
    // that the contents can't be pulled out of the box and moved
    RsaOaepSha1(Pin<Box<RsaPrivateKey>>),
    MlKem1024EcdhP384 {
        key: Pin<Box<CompositeDecapsulationKey<MlKem1024EcdhP384>>>,
        key_id: KeyId,
    },
}

/// Private key of a key pair used in a public key encryption scheme. It is used for
/// decrypting data that was encrypted with the corresponding public key.
#[derive(Clone)]
pub struct PrivateKey {
    inner: RawPrivateKey,
}

// Note that RsaPrivateKey already implements ZeroizeOnDrop, so we don't need to do anything
// We add this assertion to make sure that this is still true in the future
const _: fn() = || {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<RsaPrivateKey>();
    assert_zeroize_on_drop::<CompositeDecapsulationKey<MlKem1024EcdhP384>>();
};
impl zeroize::ZeroizeOnDrop for PrivateKey {}
impl CryptoKey for PrivateKey {}

impl PrivateKey {
    /// Generate a random PrivateKey.
    pub fn make(algorithm: PublicKeyEncryptionAlgorithm) -> Self {
        match algorithm {
            PublicKeyEncryptionAlgorithm::RsaOaepSha1 => {
                let _span = SlowCryptoSpan::start(SlowCryptoOp::RsaKeyGeneration);
                Self {
                    inner: RawPrivateKey::RsaOaepSha1(Box::pin(RsaPrivateKey::generate(
                        KeySize::Rsa2048,
                    ))),
                }
            }
            PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384 => {
                let (_, key) = CompositeKem::<MlKem1024EcdhP384>::make_key_pair()
                    .expect("a freshly sampled seed has the ML-KEM seed length");
                Self {
                    inner: RawPrivateKey::MlKem1024EcdhP384 {
                        key: Box::pin(key),
                        key_id: KeyId::make(),
                    },
                }
            }
        }
    }

    #[allow(missing_docs)]
    // Under `dangerous-crypto-debug` we intentionally log key material, so this arm uses
    // `tracing::instrument` directly (the `bitwarden_logging` wrapper enforces `skip_all`).
    // The production arm goes through the wrapper. The `allow` only applies when the dangerous
    // arm is active.
    #[cfg_attr(
        feature = "dangerous-crypto-debug",
        allow(unknown_lints, tracing_instrument)
    )]
    #[cfg_attr(feature = "dangerous-crypto-debug", tracing::instrument(err))]
    #[cfg_attr(
        not(feature = "dangerous-crypto-debug"),
        bitwarden_logging::instrument(err)
    )]
    pub fn from_pem(pem: &str) -> Result<Self> {
        Ok(Self {
            inner: RawPrivateKey::RsaOaepSha1(Box::pin(
                RsaPrivateKey::from_pkcs8_pem(pem).map_err(|_| CryptoError::InvalidKey)?,
            )),
        })
    }

    #[allow(missing_docs)]
    #[cfg_attr(
        feature = "dangerous-crypto-debug",
        allow(unknown_lints, tracing_instrument)
    )]
    #[cfg_attr(feature = "dangerous-crypto-debug", tracing::instrument(err))]
    #[cfg_attr(
        not(feature = "dangerous-crypto-debug"),
        bitwarden_logging::instrument(err)
    )]
    pub fn from_der(der: &Pkcs8PrivateKeyBytes) -> Result<Self> {
        Ok(Self {
            inner: RawPrivateKey::RsaOaepSha1(Box::pin(
                RsaPrivateKey::from_pkcs8_der(der.as_ref()).map_err(|_| CryptoError::InvalidKey)?,
            )),
        })
    }

    #[allow(missing_docs)]
    #[cfg_attr(
        feature = "dangerous-crypto-debug",
        allow(unknown_lints, tracing_instrument)
    )]
    #[cfg_attr(feature = "dangerous-crypto-debug", tracing::instrument(err))]
    #[cfg_attr(
        not(feature = "dangerous-crypto-debug"),
        bitwarden_logging::instrument(err)
    )]
    pub fn to_der(&self) -> Result<Pkcs8PrivateKeyBytes> {
        match &self.inner {
            RawPrivateKey::RsaOaepSha1(private_key) => Ok(private_key
                .to_pkcs8_der()
                .map_err(|_| CryptoError::InvalidKey)?
                .to_vec()
                .into()),
            RawPrivateKey::MlKem1024EcdhP384 { .. } => Err(CryptoError::InvalidKey),
        }
    }

    /// Builds a private key from a PKCS#8 DER (first byte `0x30`) or a COSE_Key (first byte
    /// `0xA0`–`0xBF`).
    #[cfg_attr(
        feature = "dangerous-crypto-debug",
        allow(unknown_lints, tracing_instrument)
    )]
    #[cfg_attr(feature = "dangerous-crypto-debug", tracing::instrument(err))]
    #[cfg_attr(
        not(feature = "dangerous-crypto-debug"),
        bitwarden_logging::instrument(err)
    )]
    pub fn from_encoded(bytes: &[u8]) -> Result<Self> {
        match KeyEncoding::detect(bytes)? {
            KeyEncoding::Der => Self::from_der(&Pkcs8PrivateKeyBytes::from(bytes)),
            KeyEncoding::CoseKey => {
                let cose_key = composite_kem_key::decode(bytes, KeyPart::Private)?;
                let private = cose_key.private.ok_or(CryptoError::InvalidKey)?;
                let key = CompositeDecapsulationKey::<MlKem1024EcdhP384>::from_bytes(&private)?;

                // The `pub` parameter must match the key derived from `priv`.
                if key.encapsulation_key().to_bytes() != cose_key.public {
                    return Err(CryptoError::InvalidKey);
                }

                Ok(Self {
                    inner: RawPrivateKey::MlKem1024EcdhP384 {
                        key: Box::pin(key),
                        key_id: cose_key.key_id,
                    },
                })
            }
        }
    }

    /// Serializes the private key: PKCS#8 DER for RSA, COSE_Key for composite ML-KEM.
    pub fn to_encoded(&self) -> Result<Zeroizing<Vec<u8>>> {
        match &self.inner {
            RawPrivateKey::RsaOaepSha1(_) => Ok(Zeroizing::new(self.to_der()?.to_vec())),
            RawPrivateKey::MlKem1024EcdhP384 { key, key_id } => Ok(composite_kem_key::encode(
                key_id,
                &key.encapsulation_key().to_bytes(),
                Some(&key.to_bytes()),
            )),
        }
    }

    /// Derives the public key corresponding to this private key. This is deterministic
    /// and always derives the same public key.
    pub fn to_public_key(&self) -> PublicKey {
        match &self.inner {
            RawPrivateKey::RsaOaepSha1(private_key) => PublicKey {
                inner: RawPublicKey::RsaOaepSha1(private_key.public_key()),
            },
            RawPrivateKey::MlKem1024EcdhP384 { key, key_id } => PublicKey {
                inner: RawPublicKey::MlKem1024EcdhP384 {
                    key: Box::new(key.encapsulation_key()),
                    key_id: key_id.clone(),
                },
            },
        }
    }

    pub(crate) fn inner(&self) -> &RawPrivateKey {
        &self.inner
    }
}

impl CoseKeyThumbprintExt for PrivateKey {
    fn thumbprint(&self) -> Result<CoseKeyThumbprint> {
        self.to_public_key().thumbprint()
    }
}

// We manually implement these to make sure we don't print any sensitive data
impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key_suffix = match &self.inner {
            RawPrivateKey::RsaOaepSha1(_) => "RsaOaepSha1",
            RawPrivateKey::MlKem1024EcdhP384 { .. } => "MlKem1024EcdhP384",
        };
        let mut debug_struct = f.debug_struct(format!("PrivateKey::{}", key_suffix).as_str());
        #[cfg(feature = "dangerous-crypto-debug")]
        if let Ok(encoded) = self.to_encoded() {
            debug_struct.field("key", &hex::encode(encoded.as_slice()));
        }
        debug_struct.finish()
    }
}

#[cfg(test)]
mod tests {

    use bitwarden_encoding::B64;

    use crate::{
        CoseKeyThumbprintExt, Pkcs8PrivateKeyBytes, PrivateKey, PublicKey,
        PublicKeyEncryptionAlgorithm, RawPublicKey, SpkiPublicKeyBytes, SymmetricCryptoKey,
        UnsignedSharedKey,
        content_format::{Bytes, Pkcs8PrivateKeyDerContentFormat},
    };

    #[test]
    #[ignore = "Manual test to verify debug format"]
    fn test_debug() {
        let private_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        println!("{:?}", private_key);
        let public_key = private_key.to_public_key();
        println!("{:?}", public_key);
    }

    #[test]
    fn test_asymmetric_crypto_key() {
        let pem_key_str = "-----BEGIN PRIVATE KEY-----
MIIEwAIBADANBgkqhkiG9w0BAQEFAASCBKowggSmAgEAAoIBAQDiTQVuzhdygFz5
qv14i+XFDGTnDravzUQT1hPKPGUZOUSZ1gwdNgkWqOIaOnR65BHEnL0sp4bnuiYc
afeK2JAW5Sc8Z7IxBNSuAwhQmuKx3RochMIiuCkI2/p+JvUQoJu6FBNm8OoJ4Cwm
qqHGZESMfnpQDCuDrB3JdJEdXhtmnl0C48sGjOk3WaBMcgGqn8LbJDUlyu1zdqyv
b0waJf0iV4PJm2fkUl7+57D/2TkpbCqURVnZK1FFIEg8mr6FzSN1F2pOfktkNYZw
P7MSNR7o81CkRSCMr7EkIVa+MZYMBx106BMK7FXgWB7nbSpsWKxBk7ZDHkID2fam
rEcVtrzDAgMBAAECggEBAKwq9OssGGKgjhvUnyrLJHAZ0dqIMyzk+dotkLjX4gKi
szJmyqiep6N5sStLNbsZMPtoU/RZMCW0VbJgXFhiEp2YkZU/Py5UAoqw++53J+kx
0d/IkPphKbb3xUec0+1mg5O6GljDCQuiZXS1dIa/WfeZcezclW6Dz9WovY6ePjJ+
8vEBR1icbNKzyeINd6MtPtpcgQPHtDwHvhPyUDbKDYGbLvjh9nui8h4+ZUlXKuVR
jB0ChxiKV1xJRjkrEVoulOOicd5r597WfB2ghax3pvRZ4MdXemCXm3gQYqPVKach
vGU+1cPQR/MBJZpxT+EZA97xwtFS3gqwbxJaNFcoE8ECgYEA9OaeYZhQPDo485tI
1u/Z7L/3PNape9hBQIXoW7+MgcQ5NiWqYh8Jnj43EIYa0wM/ECQINr1Za8Q5e6KR
J30FcU+kfyjuQ0jeXdNELGU/fx5XXNg/vV8GevHwxRlwzqZTCg6UExUZzbYEQqd7
l+wPyETGeua5xCEywA1nX/D101kCgYEA7I6aMFjhEjO71RmzNhqjKJt6DOghoOfQ
TjhaaanNEhLYSbenFz1mlb21mW67ulmz162saKdIYLxQNJIP8ZPmxh4ummOJI8w9
ClHfo8WuCI2hCjJ19xbQJocSbTA5aJg6lA1IDVZMDbQwsnAByPRGpaLHBT/Q9Bye
KvCMB+9amXsCgYEAx65yXSkP4sumPBrVHUub6MntERIGRxBgw/drKcPZEMWp0FiN
wEuGUBxyUWrG3F69QK/gcqGZE6F/LSu0JvptQaKqgXQiMYJsrRvhbkFvsHpQyUcZ
UZL1ebFjm5HOxPAgrQaN/bEqxOwwNRjSUWEMzUImg3c06JIZCzbinvudtKECgYEA
kY3JF/iIPI/yglP27lKDlCfeeHSYxI3+oTKRhzSAxx8rUGidenJAXeDGDauR/T7W
pt3pGNfddBBK9Z3uC4Iq3DqUCFE4f/taj7ADAJ1Q0Vh7/28/IJM77ojr8J1cpZwN
Zy2o6PPxhfkagaDjqEeN9Lrs5LD4nEvDkr5CG1vOjmMCgYEAvIBFKRm31NyF8jLi
CVuPwC5PzrW5iThDmsWTaXFpB3esUsbICO2pEz872oeQS+Em4GO5vXUlpbbFPzup
PFhA8iMJ8TAvemhvc7oM0OZqpU6p3K4seHf6BkwLxumoA3vDJfovu9RuXVcJVOnf
DnqOsltgPomWZ7xVfMkm9niL2OA=
-----END PRIVATE KEY-----";

        let der_key: B64 = "MIIEwAIBADANBgkqhkiG9w0BAQEFAASCBKowggSmAgEAAoIBAQDiTQVuzhdygFz5qv14i+XFDGTnDravzUQT1hPKPGUZOUSZ1gwdNgkWqOIaOnR65BHEnL0sp4bnuiYcafeK2JAW5Sc8Z7IxBNSuAwhQmuKx3RochMIiuCkI2/p+JvUQoJu6FBNm8OoJ4CwmqqHGZESMfnpQDCuDrB3JdJEdXhtmnl0C48sGjOk3WaBMcgGqn8LbJDUlyu1zdqyvb0waJf0iV4PJm2fkUl7+57D/2TkpbCqURVnZK1FFIEg8mr6FzSN1F2pOfktkNYZwP7MSNR7o81CkRSCMr7EkIVa+MZYMBx106BMK7FXgWB7nbSpsWKxBk7ZDHkID2famrEcVtrzDAgMBAAECggEBAKwq9OssGGKgjhvUnyrLJHAZ0dqIMyzk+dotkLjX4gKiszJmyqiep6N5sStLNbsZMPtoU/RZMCW0VbJgXFhiEp2YkZU/Py5UAoqw++53J+kx0d/IkPphKbb3xUec0+1mg5O6GljDCQuiZXS1dIa/WfeZcezclW6Dz9WovY6ePjJ+8vEBR1icbNKzyeINd6MtPtpcgQPHtDwHvhPyUDbKDYGbLvjh9nui8h4+ZUlXKuVRjB0ChxiKV1xJRjkrEVoulOOicd5r597WfB2ghax3pvRZ4MdXemCXm3gQYqPVKachvGU+1cPQR/MBJZpxT+EZA97xwtFS3gqwbxJaNFcoE8ECgYEA9OaeYZhQPDo485tI1u/Z7L/3PNape9hBQIXoW7+MgcQ5NiWqYh8Jnj43EIYa0wM/ECQINr1Za8Q5e6KRJ30FcU+kfyjuQ0jeXdNELGU/fx5XXNg/vV8GevHwxRlwzqZTCg6UExUZzbYEQqd7l+wPyETGeua5xCEywA1nX/D101kCgYEA7I6aMFjhEjO71RmzNhqjKJt6DOghoOfQTjhaaanNEhLYSbenFz1mlb21mW67ulmz162saKdIYLxQNJIP8ZPmxh4ummOJI8w9ClHfo8WuCI2hCjJ19xbQJocSbTA5aJg6lA1IDVZMDbQwsnAByPRGpaLHBT/Q9ByeKvCMB+9amXsCgYEAx65yXSkP4sumPBrVHUub6MntERIGRxBgw/drKcPZEMWp0FiNwEuGUBxyUWrG3F69QK/gcqGZE6F/LSu0JvptQaKqgXQiMYJsrRvhbkFvsHpQyUcZUZL1ebFjm5HOxPAgrQaN/bEqxOwwNRjSUWEMzUImg3c06JIZCzbinvudtKECgYEAkY3JF/iIPI/yglP27lKDlCfeeHSYxI3+oTKRhzSAxx8rUGidenJAXeDGDauR/T7Wpt3pGNfddBBK9Z3uC4Iq3DqUCFE4f/taj7ADAJ1Q0Vh7/28/IJM77ojr8J1cpZwNZy2o6PPxhfkagaDjqEeN9Lrs5LD4nEvDkr5CG1vOjmMCgYEAvIBFKRm31NyF8jLiCVuPwC5PzrW5iThDmsWTaXFpB3esUsbICO2pEz872oeQS+Em4GO5vXUlpbbFPzupPFhA8iMJ8TAvemhvc7oM0OZqpU6p3K4seHf6BkwLxumoA3vDJfovu9RuXVcJVOnfDnqOsltgPomWZ7xVfMkm9niL2OA=".parse().unwrap();
        let der_key_vec: Vec<u8> = der_key.into();

        // Load the two different formats and check they are the same key
        let pem_key = PrivateKey::from_pem(pem_key_str).unwrap();
        let der_key = PrivateKey::from_der(&Bytes::<Pkcs8PrivateKeyDerContentFormat>::from(
            der_key_vec.clone(),
        ))
        .unwrap();
        assert_eq!(pem_key.to_der().unwrap(), der_key.to_der().unwrap());

        // Check that the keys can be converted back to DER

        assert_eq!(der_key.to_der().unwrap().to_vec(), der_key_vec.clone());
        assert_eq!(pem_key.to_der().unwrap().to_vec(), der_key_vec);
    }

    #[test]
    fn test_encrypt_public_decrypt_private() {
        let private_key: B64 = concat!(
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCu9xd+vmkIPoqH",
            "NejsFZzkd1xuCn1TqGTT7ANhAEnbI/yaVt3caI30kwUC2WIToFpNgu7Ej0x2TteY",
            "OgrLrdcC4jy1SifmKYv/v3ZZxrd/eqttmH2k588panseRwHK3LVk7xA+URhQ/bjL",
            "gPM59V0uR1l+z1fmooeJPFz5WSXNObc9Jqnh45FND+U/UYHXTLSomTn7jgZFxJBK",
            "veS7q6Lat7wAnYZCF2dnPmhZoJv+SKPltA8HAGsgQGWBF1p5qxV1HrAUk8kBBnG2",
            "paj0w8p5UM6RpDdCuvKH7j1LiuWffn3b9Z4dgzmE7jsMmvzoQtypzIKaSxhqzvFO",
            "od9V8dJdAgMBAAECggEAGGIYjOIB1rOKkDHP4ljXutI0mCRPl3FMDemiBeppoIfZ",
            "G/Q3qpAKmndDt0Quwh/yfcNdvZhf1kwCCTWri/uPz5fSUIyDV3TaTRu0ZWoHaBVj",
            "Hxylg+4HRZUQj+Vi50/PWr/jQmAAVMcrMfcoTl82q2ynmP/R1vM3EsXOCjTliv5B",
            "XlMPRjj/9PDBH0dnnVcAPDOpflzOTL2f4HTFEMlmg9/tZBnd96J/cmfhjAv9XpFL",
            "FBAFZzs5pz0rwCNSR8QZNonnK7pngVUlGDLORK58y84tGmxZhGdne3CtCWey/sJ4",
            "7QF0Pe8YqWBU56926IY6DcSVBuQGZ6vMCNlU7J8D2QKBgQDXyh3t2TicM/n1QBLk",
            "zLoGmVUmxUGziHgl2dnJiGDtyOAU3+yCorPgFaCie29s5qm4b0YEGxUxPIrRrEro",
            "h0FfKn9xmr8CdmTPTcjJW1+M7bxxq7oBoU/QzKXgIHlpeCjjnvPJt0PcNkNTjCXv",
            "shsrINh2rENoe/x79eEfM/N5eQKBgQDPkYSmYyALoNq8zq0A4BdR+F5lb5Fj5jBH",
            "Jk68l6Uti+0hRbJ2d1tQTLkU+eCPQLGBl6fuc1i4K5FV7v14jWtRPdD7wxrkRi3j",
            "ilqQwLBOU6Bj3FK4DvlLF+iYTuBWj2/KcxflXECmsjitKHLK6H7kFEiuJql+NAHU",
            "U9EFXepLBQKBgQDQ+HCnZ1bFHiiP8m7Zl9EGlvK5SwlnPV9s+F1KJ4IGhCNM09UM",
            "ZVfgR9F5yCONyIrPiyK40ylgtwqQJlOcf281I8irUXpsfg7+Gou5Q31y0r9NLUpC",
            "Td8niyePtqMdGjouxD2+OHXFCd+FRxFt4IMi7vnxYr0csAVAXkqWlw7PsQKBgH/G",
            "/PnQm7GM3BrOwAGB8dksJDAddkshMScblezTDYP0V43b8firkTLliCo5iNum357/",
            "VQmdSEhXyag07yR/Kklg3H2fpbZQ3X7tdMMXW3FcWagfwWw9C4oGtdDM/Z1Lv23J",
            "XDR9je8QV4OBGul+Jl8RfYx3kG94ZIfo8Qt0vP5hAoGARjAzdCGYz42NwaUk8n94",
            "W2RuKHtTV9vtjaAbfPFbZoGkT7sXNJVlrA0C+9f+H9rOTM3mX59KrjmLVzde4Vhs",
            "avWMShuK4vpAiDQLU7GyABvi5CR6Ld+AT+LSzxHhVe0ASOQPNCA2SOz3RQvgPi7R",
            "GDgRMUB6cL3IRVzcR0dC6cY=",
        )
        .parse()
        .unwrap();

        let public_key: B64 = concat!(
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArvcXfr5pCD6KhzXo7BWc",
            "5Hdcbgp9U6hk0+wDYQBJ2yP8mlbd3GiN9JMFAtliE6BaTYLuxI9Mdk7XmDoKy63X",
            "AuI8tUon5imL/792Wca3f3qrbZh9pOfPKWp7HkcByty1ZO8QPlEYUP24y4DzOfVd",
            "LkdZfs9X5qKHiTxc+VklzTm3PSap4eORTQ/lP1GB10y0qJk5+44GRcSQSr3ku6ui",
            "2re8AJ2GQhdnZz5oWaCb/kij5bQPBwBrIEBlgRdaeasVdR6wFJPJAQZxtqWo9MPK",
            "eVDOkaQ3Qrryh+49S4rln3592/WeHYM5hO47DJr86ELcqcyCmksYas7xTqHfVfHS",
            "XQIDAQAB",
        )
        .parse()
        .unwrap();

        let private_key = Pkcs8PrivateKeyBytes::from(private_key.as_bytes());
        let private_key = PrivateKey::from_der(&private_key).unwrap();
        let public_key = PublicKey::from_der(&SpkiPublicKeyBytes::from(&public_key)).unwrap();

        let raw_key = SymmetricCryptoKey::make_aes256_cbc_hmac_key();
        #[expect(deprecated)]
        let encrypted = UnsignedSharedKey::encapsulate_key_unsigned(&raw_key, &public_key).unwrap();
        #[expect(deprecated)]
        let decrypted = encrypted.decapsulate_key_unsigned(&private_key).unwrap();

        assert_eq!(raw_key, decrypted);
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

    // A fixed RSA-2048 key pair (PKCS#8 / SPKI base64), reused from the encrypt/decrypt test.
    const RSA_PRIVATE_KEY_B64: &str = concat!(
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCu9xd+vmkIPoqH",
        "NejsFZzkd1xuCn1TqGTT7ANhAEnbI/yaVt3caI30kwUC2WIToFpNgu7Ej0x2TteY",
        "OgrLrdcC4jy1SifmKYv/v3ZZxrd/eqttmH2k588panseRwHK3LVk7xA+URhQ/bjL",
        "gPM59V0uR1l+z1fmooeJPFz5WSXNObc9Jqnh45FND+U/UYHXTLSomTn7jgZFxJBK",
        "veS7q6Lat7wAnYZCF2dnPmhZoJv+SKPltA8HAGsgQGWBF1p5qxV1HrAUk8kBBnG2",
        "paj0w8p5UM6RpDdCuvKH7j1LiuWffn3b9Z4dgzmE7jsMmvzoQtypzIKaSxhqzvFO",
        "od9V8dJdAgMBAAECggEAGGIYjOIB1rOKkDHP4ljXutI0mCRPl3FMDemiBeppoIfZ",
        "G/Q3qpAKmndDt0Quwh/yfcNdvZhf1kwCCTWri/uPz5fSUIyDV3TaTRu0ZWoHaBVj",
        "Hxylg+4HRZUQj+Vi50/PWr/jQmAAVMcrMfcoTl82q2ynmP/R1vM3EsXOCjTliv5B",
        "XlMPRjj/9PDBH0dnnVcAPDOpflzOTL2f4HTFEMlmg9/tZBnd96J/cmfhjAv9XpFL",
        "FBAFZzs5pz0rwCNSR8QZNonnK7pngVUlGDLORK58y84tGmxZhGdne3CtCWey/sJ4",
        "7QF0Pe8YqWBU56926IY6DcSVBuQGZ6vMCNlU7J8D2QKBgQDXyh3t2TicM/n1QBLk",
        "zLoGmVUmxUGziHgl2dnJiGDtyOAU3+yCorPgFaCie29s5qm4b0YEGxUxPIrRrEro",
        "h0FfKn9xmr8CdmTPTcjJW1+M7bxxq7oBoU/QzKXgIHlpeCjjnvPJt0PcNkNTjCXv",
        "shsrINh2rENoe/x79eEfM/N5eQKBgQDPkYSmYyALoNq8zq0A4BdR+F5lb5Fj5jBH",
        "Jk68l6Uti+0hRbJ2d1tQTLkU+eCPQLGBl6fuc1i4K5FV7v14jWtRPdD7wxrkRi3j",
        "ilqQwLBOU6Bj3FK4DvlLF+iYTuBWj2/KcxflXECmsjitKHLK6H7kFEiuJql+NAHU",
        "U9EFXepLBQKBgQDQ+HCnZ1bFHiiP8m7Zl9EGlvK5SwlnPV9s+F1KJ4IGhCNM09UM",
        "ZVfgR9F5yCONyIrPiyK40ylgtwqQJlOcf281I8irUXpsfg7+Gou5Q31y0r9NLUpC",
        "Td8niyePtqMdGjouxD2+OHXFCd+FRxFt4IMi7vnxYr0csAVAXkqWlw7PsQKBgH/G",
        "/PnQm7GM3BrOwAGB8dksJDAddkshMScblezTDYP0V43b8firkTLliCo5iNum357/",
        "VQmdSEhXyag07yR/Kklg3H2fpbZQ3X7tdMMXW3FcWagfwWw9C4oGtdDM/Z1Lv23J",
        "XDR9je8QV4OBGul+Jl8RfYx3kG94ZIfo8Qt0vP5hAoGARjAzdCGYz42NwaUk8n94",
        "W2RuKHtTV9vtjaAbfPFbZoGkT7sXNJVlrA0C+9f+H9rOTM3mX59KrjmLVzde4Vhs",
        "avWMShuK4vpAiDQLU7GyABvi5CR6Ld+AT+LSzxHhVe0ASOQPNCA2SOz3RQvgPi7R",
        "GDgRMUB6cL3IRVzcR0dC6cY=",
    );
    const RSA_PUBLIC_KEY_B64: &str = concat!(
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArvcXfr5pCD6KhzXo7BWc",
        "5Hdcbgp9U6hk0+wDYQBJ2yP8mlbd3GiN9JMFAtliE6BaTYLuxI9Mdk7XmDoKy63X",
        "AuI8tUon5imL/792Wca3f3qrbZh9pOfPKWp7HkcByty1ZO8QPlEYUP24y4DzOfVd",
        "LkdZfs9X5qKHiTxc+VklzTm3PSap4eORTQ/lP1GB10y0qJk5+44GRcSQSr3ku6ui",
        "2re8AJ2GQhdnZz5oWaCb/kij5bQPBwBrIEBlgRdaeasVdR6wFJPJAQZxtqWo9MPK",
        "eVDOkaQ3Qrryh+49S4rln3592/WeHYM5hO47DJr86ELcqcyCmksYas7xTqHfVfHS",
        "XQIDAQAB",
    );

    fn composite_private_key() -> PrivateKey {
        PrivateKey::make(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384)
    }

    /// Decodes `cose_key`, applies `mutate`, and re-encodes it canonically.
    fn mutate_cose_key(cose_key: &[u8], mutate: impl FnOnce(&mut coset::CoseKey)) -> Vec<u8> {
        use coset::CborSerializable;

        let mut key = coset::CoseKey::from_slice(cose_key).unwrap();
        mutate(&mut key);
        key.to_vec().unwrap()
    }

    /// Sets the AKP parameter `label` to `value`.
    fn set_param(key: &mut coset::CoseKey, label: i64, value: Vec<u8>) {
        key.params
            .retain(|(existing, _)| existing != &coset::Label::Int(label));
        key.params
            .push((coset::Label::Int(label), ciborium::Value::Bytes(value)));
    }

    #[test]
    fn test_composite_private_key_round_trip() {
        let private_key = composite_private_key();
        let encoded = private_key.to_encoded().unwrap();
        let decoded = PrivateKey::from_encoded(&encoded).unwrap();

        assert_eq!(decoded.to_encoded().unwrap(), encoded);
        assert_eq!(decoded.to_public_key(), private_key.to_public_key());
        assert!(private_key.to_der().is_err());
    }

    #[test]
    fn test_composite_public_key_round_trip() {
        let public_key = composite_private_key().to_public_key();
        let encoded = public_key.to_encoded().unwrap();

        assert_eq!(PublicKey::from_encoded(&encoded).unwrap(), public_key);
        assert!(public_key.key_id().is_some());
        assert!(public_key.to_der().is_err());

        let b64 = public_key.to_string();
        assert_eq!(b64.parse::<PublicKey>().unwrap(), public_key);

        let json = serde_json::to_string(&public_key).unwrap();
        assert_eq!(
            serde_json::from_str::<PublicKey>(&json).unwrap(),
            public_key
        );
    }

    #[test]
    fn test_from_encoded_detects_der() {
        let public_key =
            PublicKey::from_encoded(RSA_PUBLIC_KEY_B64.parse::<B64>().unwrap().as_bytes()).unwrap();
        assert_eq!(public_key.key_id(), None);

        let private_key =
            PrivateKey::from_encoded(RSA_PRIVATE_KEY_B64.parse::<B64>().unwrap().as_bytes())
                .unwrap();
        assert_eq!(private_key.to_public_key(), public_key);
    }

    #[test]
    fn test_from_encoded_rejects_unknown_first_byte() {
        let public_key = composite_private_key().to_public_key();
        let mut encoded = public_key.to_encoded().unwrap();

        for first_byte in [0x00, 0x2f, 0x31, 0x9f, 0xc0, 0xff] {
            encoded[0] = first_byte;
            assert!(PublicKey::from_encoded(&encoded).is_err());
            assert!(PrivateKey::from_encoded(&encoded).is_err());
        }
        assert!(PublicKey::from_encoded(&[]).is_err());
        assert!(PrivateKey::from_encoded(&[]).is_err());
    }

    #[test]
    fn test_from_encoded_rejects_raw_composite_key() {
        let RawPublicKey::MlKem1024EcdhP384 { key, .. } =
            composite_private_key().to_public_key().inner
        else {
            panic!("composite key");
        };

        assert!(PublicKey::from_encoded(&key.to_bytes()).is_err());
    }

    #[test]
    fn test_composite_key_rejects_trailing_bytes() {
        let private_key = composite_private_key();

        let mut public = private_key.to_public_key().to_encoded().unwrap();
        public.push(0);
        assert!(PublicKey::from_encoded(&public).is_err());

        let mut private = private_key.to_encoded().unwrap().to_vec();
        private.push(0);
        assert!(PrivateKey::from_encoded(&private).is_err());
    }

    #[test]
    fn test_composite_key_rejects_non_canonical_encoding() {
        let public = composite_private_key()
            .to_public_key()
            .to_encoded()
            .unwrap();

        // Re-encode the map with indefinite length: 0xBF <entries> 0xFF.
        let entry_count = (public[0] & 0x1f) as usize;
        assert!(entry_count < 24);
        let mut indefinite = vec![0xbf];
        indefinite.extend_from_slice(&public[1..]);
        indefinite.push(0xff);

        assert!(PublicKey::from_encoded(&indefinite).is_err());
    }

    #[test]
    fn test_composite_public_key_rejects_private_parameter() {
        let private_key = composite_private_key();

        assert!(PublicKey::from_encoded(&private_key.to_encoded().unwrap()).is_err());
    }

    #[test]
    fn test_composite_private_key_rejects_missing_private_parameter() {
        let public = composite_private_key()
            .to_public_key()
            .to_encoded()
            .unwrap();

        assert!(PrivateKey::from_encoded(&public).is_err());
    }

    #[test]
    fn test_composite_private_key_rejects_mismatched_public_parameter() {
        let RawPublicKey::MlKem1024EcdhP384 { key, .. } =
            composite_private_key().to_public_key().inner
        else {
            panic!("composite key");
        };

        let private = composite_private_key().to_encoded().unwrap();
        let mismatched = mutate_cose_key(&private, |k| set_param(k, -1, key.to_bytes()));

        assert!(PrivateKey::from_encoded(&mismatched).is_err());
    }

    #[test]
    fn test_composite_key_rejects_wrong_fields() {
        use coset::{
            Algorithm, KeyType, Label, RegisteredLabel,
            iana::{self, KeyOperation},
        };

        let public = composite_private_key()
            .to_public_key()
            .to_encoded()
            .unwrap();

        // Re-encoding without changes stays valid.
        assert!(PublicKey::from_encoded(&mutate_cose_key(&public, |_| {})).is_ok());

        type Mutation = Box<dyn FnOnce(&mut coset::CoseKey)>;
        let mutations: Vec<Mutation> = vec![
            Box::new(|k| k.kty = KeyType::Assigned(iana::KeyType::OKP)),
            Box::new(|k| k.alg = Some(Algorithm::Assigned(iana::Algorithm::ML_DSA_44))),
            Box::new(|k| k.alg = None),
            Box::new(|k| k.key_id = vec![0; 15]),
            Box::new(|k| k.key_id = vec![]),
            Box::new(|k| {
                k.key_ops
                    .insert(RegisteredLabel::Assigned(KeyOperation::Encrypt));
            }),
            Box::new(|k| k.base_iv = vec![0; 12]),
            Box::new(|k| set_param(k, -3, vec![0])),
            Box::new(|k| set_param(k, -1, vec![0; 32])),
            Box::new(|k| k.params.clear()),
            Box::new(|k| {
                k.params.push((
                    Label::Text("x".to_string()),
                    ciborium::Value::Bytes(vec![0]),
                ))
            }),
            Box::new(|k| {
                k.params[0].1 = ciborium::Value::from(1);
            }),
        ];
        for mutation in mutations {
            assert!(PublicKey::from_encoded(&mutate_cose_key(&public, mutation)).is_err());
        }
    }

    #[test]
    fn test_composite_thumbprint_private_matches_public() {
        let private_key = composite_private_key();
        assert_eq!(
            private_key.thumbprint().unwrap(),
            private_key.to_public_key().thumbprint().unwrap()
        );
    }

    #[test]
    fn test_thumbprint_private_matches_public() {
        let private_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        assert_eq!(
            private_key.thumbprint().unwrap(),
            private_key.to_public_key().thumbprint().unwrap()
        );
    }

    #[test]
    fn test_thumbprint_rsa_vector() {
        let private_key_bytes: B64 = RSA_PRIVATE_KEY_B64.parse().unwrap();
        let private_key =
            PrivateKey::from_der(&Pkcs8PrivateKeyBytes::from(private_key_bytes.as_bytes()))
                .unwrap();
        let public_key = PublicKey::from_der(&SpkiPublicKeyBytes::from(
            RSA_PUBLIC_KEY_B64.parse::<B64>().unwrap().as_bytes(),
        ))
        .unwrap();

        assert_eq!(
            private_key.thumbprint().unwrap(),
            public_key.thumbprint().unwrap()
        );
        assert_eq!(
            public_key.thumbprint().unwrap().to_hex(),
            "04fbcfa50c5805171304cc5b4794c25d77f7359d8a201828a5d7ef89162463aa"
        );
    }
}
