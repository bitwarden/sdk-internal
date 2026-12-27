use std::pin::Pin;

use bitwarden_crypto_primitives::rsa::{KeySize, PrivateKey as RsaPrivateKey};
use zeroize::Zeroizing;

use super::{KeyEncoding, PublicKeyEncryptionAlgorithm, public_key::PublicKey};
use crate::{
    CoseKeyBytes, CoseKeyThumbprint, CryptoKey, EncString, KeyDecryptable, KeyEncryptable, KeyId,
    Pkcs8PrivateKeyBytes, SymmetricCryptoKey,
    cose::{CoseKeyThumbprintExt, composite_kem_key::CompositeKemCosePrivateKey},
    error::{CryptoError, Result},
    hazmat::composite_kem::{CompositeDecapsulationKey, CompositeKem, MlKem1024EcdhP384},
    slow_crypto_span::{SlowCryptoOp, SlowCryptoSpan},
};

/// Serialized private key, typed by its format.
pub(crate) enum EncodedPrivateKey {
    /// PKCS#8 DER, for RSA.
    Pkcs8(Pkcs8PrivateKeyBytes),
    /// COSE_Key, for composite ML-KEM.
    CoseKey(CoseKeyBytes),
}

impl KeyEncryptable<SymmetricCryptoKey, EncString> for &EncodedPrivateKey {
    fn encrypt_with_key(self, key: &SymmetricCryptoKey) -> Result<EncString> {
        match self {
            EncodedPrivateKey::Pkcs8(bytes) => bytes.encrypt_with_key(key),
            EncodedPrivateKey::CoseKey(bytes) => bytes.encrypt_with_key(key),
        }
    }
}

impl KeyDecryptable<SymmetricCryptoKey, PrivateKey> for EncString {
    #[bitwarden_logging::instrument(err)]
    fn decrypt_with_key(&self, key: &SymmetricCryptoKey) -> Result<PrivateKey> {
        let encoded: Zeroizing<Vec<u8>> = Zeroizing::new(self.decrypt_with_key(key)?);
        PrivateKey::from_encoded(&encoded)
    }
}

#[derive(Clone)]
pub(crate) enum RawPrivateKey {
    // RsaPrivateKey is not a Copy type so this isn't completely necessary, but
    // to keep the compiler from making stack copies when moving this struct around,
    // we use a Box to keep the values on the heap. We also pin the box to make sure
    // that the contents can't be pulled out of the box and moved
    RsaOaepSha1(Pin<Box<RsaPrivateKey>>),
    MlKem1024EcdhP384(Pin<Box<CompositeDecapsulationKey<MlKem1024EcdhP384>>>),
}

/// Private key of a key pair used in a public key encryption scheme. It is used for
/// decrypting data that was encrypted with the corresponding public key.
#[derive(Clone)]
pub struct PrivateKey {
    key_id: KeyId,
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
                let key = Box::pin(RsaPrivateKey::generate(KeySize::Rsa2048));
                Self {
                    key_id: PublicKey::from(key.public_key()).key_id(),
                    inner: RawPrivateKey::RsaOaepSha1(key),
                }
            }
            PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384 => {
                let (_, key) = CompositeKem::<MlKem1024EcdhP384>::make_key_pair()
                    .expect("a freshly sampled seed has the ML-KEM seed length");
                Self {
                    key_id: KeyId::make(),
                    inner: RawPrivateKey::MlKem1024EcdhP384(Box::pin(key)),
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
        let key =
            Box::pin(RsaPrivateKey::from_pkcs8_pem(pem).map_err(|_| CryptoError::InvalidKey)?);
        Ok(Self {
            key_id: PublicKey::from(key.public_key()).key_id(),
            inner: RawPrivateKey::RsaOaepSha1(key),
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
        let key = Box::pin(
            RsaPrivateKey::from_pkcs8_der(der.as_ref()).map_err(|_| CryptoError::InvalidKey)?,
        );
        Ok(Self {
            key_id: PublicKey::from(key.public_key()).key_id(),
            inner: RawPrivateKey::RsaOaepSha1(key),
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

    /// Parses a private key from a DER or a COSE_Key. Which key type it is, is decided based on
    /// the first byte(s).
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
                let cose_key = CompositeKemCosePrivateKey::decode(bytes)?;
                let key =
                    CompositeDecapsulationKey::<MlKem1024EcdhP384>::from_bytes(&cose_key.private)?;

                // The `pub` parameter must match the key derived from `priv`.
                if key.encapsulation_key().to_bytes() != cose_key.public {
                    return Err(CryptoError::InvalidKey);
                }

                Ok(Self {
                    key_id: cose_key.key_id,
                    inner: RawPrivateKey::MlKem1024EcdhP384(Box::pin(key)),
                })
            }
        }
    }

    /// Serializes the private key: PKCS#8 DER for RSA, COSE_Key for composite ML-KEM.
    pub fn to_encoded(&self) -> Result<Zeroizing<Vec<u8>>> {
        match &self.inner {
            RawPrivateKey::RsaOaepSha1(_) => Ok(Zeroizing::new(self.to_der()?.to_vec())),
            RawPrivateKey::MlKem1024EcdhP384(key) => Ok(CompositeKemCosePrivateKey {
                key_id: self.key_id.clone(),
                public: key.encapsulation_key().to_bytes().to_vec(),
                private: Zeroizing::new(key.to_bytes().to_vec()),
            }
            .encode()),
        }
    }

    /// Serializes the private key, typed by its format.
    pub(crate) fn to_typed_encoded(&self) -> Result<EncodedPrivateKey> {
        match &self.inner {
            RawPrivateKey::RsaOaepSha1(_) => Ok(EncodedPrivateKey::Pkcs8(self.to_der()?)),
            RawPrivateKey::MlKem1024EcdhP384 { .. } => Ok(EncodedPrivateKey::CoseKey(
                CoseKeyBytes::from(self.to_encoded()?.as_slice()),
            )),
        }
    }

    /// Derives the public key corresponding to this private key. This is deterministic
    /// and always derives the same public key.
    pub fn to_public_key(&self) -> PublicKey {
        match &self.inner {
            RawPrivateKey::RsaOaepSha1(private_key) => PublicKey::from(private_key.public_key()),
            RawPrivateKey::MlKem1024EcdhP384(key) => {
                PublicKey::from((self.key_id.clone(), key.encapsulation_key()))
            }
        }
    }

    pub(crate) fn inner(&self) -> &RawPrivateKey {
        &self.inner
    }

    /// Returns the key ID. It matches [`PublicKey::key_id`] of the derived public key.
    pub(crate) fn key_id(&self) -> KeyId {
        self.key_id.clone()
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

    // A fixed ML-KEM-1024 + ECDH-P384 composite private key (COSE_Key base64).
    const COMPOSITE_PRIVATE_KEY_B64: &str = concat!(
        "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",
        "BSuBBAAi",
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

        let private_key =
            PrivateKey::from_encoded(RSA_PRIVATE_KEY_B64.parse::<B64>().unwrap().as_bytes())
                .unwrap();
        assert_eq!(private_key.to_public_key(), public_key);
    }

    #[test]
    fn test_rsa_key_id_is_truncated_thumbprint() {
        let public_key =
            PublicKey::from_encoded(RSA_PUBLIC_KEY_B64.parse::<B64>().unwrap().as_bytes()).unwrap();
        let private_key =
            PrivateKey::from_encoded(RSA_PRIVATE_KEY_B64.parse::<B64>().unwrap().as_bytes())
                .unwrap();

        let thumbprint = public_key.thumbprint().unwrap();
        assert_eq!(public_key.key_id().as_slice(), &thumbprint.as_bytes()[..16]);
        assert_eq!(private_key.key_id(), public_key.key_id());
    }

    #[test]
    fn test_composite_key_id_survives_round_trip() {
        let private_key = composite_private_key();
        let public_key = private_key.to_public_key();

        assert_eq!(private_key.key_id(), public_key.key_id());
        assert_eq!(
            PrivateKey::from_encoded(&private_key.to_encoded().unwrap())
                .unwrap()
                .key_id(),
            private_key.key_id()
        );
        assert_eq!(
            PublicKey::from_encoded(&public_key.to_encoded().unwrap())
                .unwrap()
                .key_id(),
            public_key.key_id()
        );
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
        let RawPublicKey::MlKem1024EcdhP384(key) = composite_private_key().to_public_key().inner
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
        let RawPublicKey::MlKem1024EcdhP384(key) = composite_private_key().to_public_key().inner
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

    #[test]
    fn test_thumbprint_composite_vector() {
        let private_key =
            PrivateKey::from_encoded(COMPOSITE_PRIVATE_KEY_B64.parse::<B64>().unwrap().as_bytes())
                .unwrap();

        assert_eq!(
            private_key.thumbprint().unwrap(),
            private_key.to_public_key().thumbprint().unwrap()
        );
        assert_eq!(
            private_key.thumbprint().unwrap().to_hex(),
            "6fdaacfef979ad7f3179413961c7d91c9e53a26d9620f7974e45c63656aa4475"
        );
    }
}
