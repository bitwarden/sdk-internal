//! The cryptographic backend used by the passkey-rs authenticator, and conversions between the
//! COSE keys passkey-rs uses and the PKCS#8 keys stored in the vault.

use std::ops::RangeInclusive;

use bitwarden_crypto_primitives::{
    ml_dsa_44 as ml_dsa_44_primitives, ml_dsa_65 as ml_dsa_65_primitives,
    ml_dsa_87 as ml_dsa_87_primitives, p256 as p256_primitives, p384 as p384_primitives,
    p521 as p521_primitives,
};
use coset::{
    CoseKey, RegisteredLabelWithPrivate,
    iana::{self, EnumI64},
};
use passkey::crypto::{
    CryptoBackend, Pkcs8, SecretKeyT,
    rng::RngBackend,
    rust_crypto::{RustCryptoSecretKey, RustCryptoSha2},
};
use rand::{Rng, RngExt};
use thiserror::Error;

/// Signing algorithms the authenticator supports.
pub(crate) const SUPPORTED_ALGORITHMS: [iana::Algorithm; 6] = [
    iana::Algorithm::ES256,
    iana::Algorithm::ES384,
    iana::Algorithm::ES512,
    iana::Algorithm::ML_DSA_44,
    iana::Algorithm::ML_DSA_65,
    iana::Algorithm::ML_DSA_87,
];

/// An elliptic curve used by an ECDSA passkey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    /// NIST P-256 (`secp256r1`).
    P256,
    /// NIST P-384 (`secp384r1`).
    P384,
    /// NIST P-521 (`secp521r1`).
    P521,
}

impl Curve {
    /// The `keyCurve` stored in the vault for this curve.
    pub fn as_str(self) -> &'static str {
        match self {
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
            Curve::P521 => "P-521",
        }
    }
}

/// The key algorithm of a passkey, as stored in the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasskeyAlgorithm {
    /// ECDSA on the given curve.
    Ecdsa(Curve),
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204).
    MlDsa87,
}

impl PasskeyAlgorithm {
    /// The passkey algorithm for a COSE `algorithm`, if supported.
    pub(crate) fn from_cose_algorithm(algorithm: iana::Algorithm) -> Option<Self> {
        match algorithm {
            iana::Algorithm::ES256 | iana::Algorithm::ESP256 => Some(Self::Ecdsa(Curve::P256)),
            iana::Algorithm::ES384 | iana::Algorithm::ESP384 => Some(Self::Ecdsa(Curve::P384)),
            iana::Algorithm::ES512 | iana::Algorithm::ESP512 => Some(Self::Ecdsa(Curve::P521)),
            iana::Algorithm::ML_DSA_44 => Some(Self::MlDsa44),
            iana::Algorithm::ML_DSA_65 => Some(Self::MlDsa65),
            iana::Algorithm::ML_DSA_87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// The `keyAlgorithm` stored in the vault.
    pub fn key_algorithm(self) -> &'static str {
        match self {
            Self::Ecdsa(_) => "ECDSA",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// The `keyCurve` stored in the vault. Empty for algorithms without a curve.
    pub fn key_curve(self) -> &'static str {
        match self {
            Self::Ecdsa(curve) => curve.as_str(),
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => "",
        }
    }
}

/// The signature algorithm and parameters for the given COSE key.
pub(crate) fn algorithm_for_cose_key(cose_key: &CoseKey) -> Option<PasskeyAlgorithm> {
    let Some(RegisteredLabelWithPrivate::Assigned(alg)) = cose_key.alg else {
        return None;
    };
    PasskeyAlgorithm::from_cose_algorithm(alg)
}

/// [CryptoBackend] for the Bitwarden authenticator.
///
/// Keys are generated with [bitwarden_crypto_primitives] and handed to passkey-rs' RustCrypto
/// implementation as PKCS#8. Other randomness comes from [bitwarden_random], the SDK's single
/// source of randomness. Currently, we only support ECDSA (P-256, P-384 and P-521
/// curves) and ML-DSA passkeys.
pub(crate) struct BitwardenFidoCrypto;

impl CryptoBackend for BitwardenFidoCrypto {
    type Rng = BitwardenFidoRng;
    type Sha256 = RustCryptoSha2;
    type SecretKey = RustCryptoSecretKey;

    fn enumerate_algorithms(&self) -> Vec<iana::Algorithm> {
        SUPPORTED_ALGORITHMS.to_vec()
    }

    fn generate_key(
        &self,
        algorithm: iana::Algorithm,
    ) -> Result<Self::SecretKey, passkey::crypto::Error> {
        let pkcs8 = match algorithm {
            iana::Algorithm::ES256 | iana::Algorithm::ESP256 => {
                p256_primitives::SecretKey::generate().to_pkcs8_der()?
            }
            iana::Algorithm::ES384 | iana::Algorithm::ESP384 => {
                p384_primitives::SigningKey::generate().to_pkcs8_der()?
            }
            iana::Algorithm::ES512 | iana::Algorithm::ESP512 => {
                p521_primitives::SigningKey::generate().to_pkcs8_der()?
            }
            iana::Algorithm::ML_DSA_44 => {
                ml_dsa_44_primitives::SigningKey::generate().to_pkcs8_der()?
            }
            iana::Algorithm::ML_DSA_65 => {
                ml_dsa_65_primitives::SigningKey::generate().to_pkcs8_der()?
            }
            iana::Algorithm::ML_DSA_87 => {
                ml_dsa_87_primitives::SigningKey::generate().to_pkcs8_der()?
            }
            _ => return Err(Box::new(UnsupportedAlgorithmError)),
        };
        RustCryptoSecretKey::from_pkcs8(&pkcs8)
    }
}

#[derive(Debug, Error)]
#[error("Unsupported passkey algorithm")]
struct UnsupportedAlgorithmError;

/// [RngBackend] backed by [bitwarden_random].
pub(crate) struct BitwardenFidoRng;

impl RngBackend for BitwardenFidoRng {
    fn random_vec(len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        bitwarden_random::rng().fill_bytes(&mut bytes);
        bytes
    }

    fn random_array<const N: usize>() -> [u8; N] {
        let mut bytes = [0u8; N];
        bitwarden_random::rng().fill_bytes(&mut bytes);
        bytes
    }

    fn from_range(range: RangeInclusive<u8>) -> u8 {
        bitwarden_random::rng().random_range(range)
    }
}

#[derive(Debug, Error)]
pub enum CoseKeyToPkcs8Error {
    #[error("Failed to extract private key from cose_key")]
    FailedToExtractPrivateKeyFromCoseKey,
    #[error("Failed to convert private key to PKCS#8")]
    FailedToConvertPrivateKeyToPkcs8,
}

/// Converts a passkey's COSE key to the PKCS#8 form stored in the vault.
///
/// passkey-rs accepts more key types than the vault stores, so unsupported keys are
/// rejected here.
pub(crate) fn cose_key_to_pkcs8(cose_key: &CoseKey) -> Result<Vec<u8>, CoseKeyToPkcs8Error> {
    if algorithm_for_cose_key(cose_key).is_none() {
        tracing::error!("Unsupported cose_key algorithm.");
        return Err(CoseKeyToPkcs8Error::FailedToExtractPrivateKeyFromCoseKey);
    }

    let secret_key = RustCryptoSecretKey::from_cose_key(cose_key).map_err(|error| {
        tracing::error!(?error, "Failed to extract private key from cose_key.");
        CoseKeyToPkcs8Error::FailedToExtractPrivateKeyFromCoseKey
    })?;

    secret_key.to_pkcs8().map_err(|error| {
        tracing::error!(%error, "Failed to convert private key to PKCS#8.");
        CoseKeyToPkcs8Error::FailedToConvertPrivateKeyToPkcs8
    })
}

#[derive(Debug, Error)]
#[error("Failed to extract private key from secret_key")]
pub struct PrivateKeyFromSecretKeyError;

/// Converts a passkey's stored PKCS#8 key to the COSE key passkey-rs uses.
///
/// passkey-rs accepts more key types than the vault stores, so unsupported keys are
/// rejected here.
pub fn pkcs8_to_cose_key(secret_key: &[u8]) -> Result<CoseKey, PrivateKeyFromSecretKeyError> {
    let secret_key = RustCryptoSecretKey::from_pkcs8(secret_key).map_err(|error| {
        tracing::error!(%error, "Failed to extract private key from secret_key.");
        PrivateKeyFromSecretKeyError
    })?;

    let cose_key = secret_key.to_cose_key();
    if algorithm_for_cose_key(&cose_key).is_none() {
        let alg = match cose_key.alg {
            Some(RegisteredLabelWithPrivate::Assigned(alg)) => Some(alg.to_i64().to_string()),
            Some(RegisteredLabelWithPrivate::PrivateUse(alg)) => Some(alg.to_string()),
            Some(RegisteredLabelWithPrivate::Text(alg)) => Some(alg),
            _ => None,
        };
        tracing::error!(?alg, "Stored passkey is an unknown key type");
        return Err(PrivateKeyFromSecretKeyError);
    }
    Ok(cose_key)
}

#[cfg(test)]
mod tests {
    use coset::{
        Label,
        cbor::Value,
        iana::{self, Algorithm::ML_DSA_44, EnumI64},
    };
    use passkey::crypto::{CoseKeyConversionError, PublicKeyT, rust_crypto::RustCryptoPublicKey};

    use super::*;

    fn ec2_param(cose_key: &CoseKey, param: iana::Ec2KeyParameter) -> Option<&Value> {
        cose_key
            .params
            .iter()
            .find(|(label, _)| *label == Label::Int(param.to_i64()))
            .map(|(_, value)| value)
    }

    fn private_key_for_testing() -> CoseKey {
        // Hardcoded CoseKey for testing purposes
        let bytes = vec![
            166, 1, 2, 3, 38, 32, 1, 33, 88, 32, 200, 30, 161, 146, 196, 121, 165, 149, 92, 232,
            49, 48, 245, 253, 73, 234, 204, 3, 209, 153, 166, 77, 59, 232, 70, 16, 206, 77, 84,
            156, 28, 77, 34, 88, 32, 82, 141, 165, 28, 241, 82, 31, 33, 183, 206, 29, 91, 93, 111,
            216, 216, 26, 62, 211, 49, 191, 86, 238, 118, 241, 124, 131, 106, 214, 95, 170, 160,
            35, 88, 32, 147, 171, 4, 49, 68, 170, 47, 51, 74, 211, 94, 40, 212, 244, 95, 55, 154,
            92, 171, 241, 0, 55, 84, 151, 79, 244, 151, 198, 135, 45, 97, 238,
        ];

        <CoseKey as coset::CborSerializable>::from_slice(bytes.as_slice()).unwrap()
    }

    #[test]
    fn test_cose_key_to_pkcs8_and_back() {
        let cose_key = private_key_for_testing();

        let pkcs8 = cose_key_to_pkcs8(&cose_key).expect("CoseKey to PKCS8 failed");
        let cose_key2 = pkcs8_to_cose_key(&pkcs8).expect("PKCS8 to CoseKey failed");

        assert_eq!(cose_key, cose_key2);
    }

    fn pkcs8_key_for_testing() -> Vec<u8> {
        vec![
            0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
            0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04,
            0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20, 0x06, 0x76, 0x5e, 0x85, 0xe0, 0x7f,
            0xef, 0x43, 0xaa, 0x17, 0xe0, 0x7a, 0xd7, 0x85, 0x63, 0x01, 0x80, 0x70, 0x8c, 0x6c,
            0x61, 0x43, 0x7d, 0xc3, 0xb1, 0xe6, 0xf9, 0x09, 0x24, 0xeb, 0x1f, 0xf5, 0xa1, 0x44,
            0x03, 0x42, 0x00, 0x04, 0x35, 0x9a, 0x52, 0xf3, 0x82, 0x44, 0x66, 0x5f, 0x3f, 0xe2,
            0xc4, 0x0b, 0x1c, 0x16, 0x34, 0xc5, 0x60, 0x07, 0x3a, 0x25, 0xfe, 0x7e, 0x7f, 0x7f,
            0xda, 0xd4, 0x1c, 0x36, 0x90, 0x00, 0xee, 0xb1, 0x8e, 0x92, 0xb3, 0xac, 0x91, 0x7f,
            0xb1, 0x8c, 0xa4, 0x85, 0xe7, 0x03, 0x07, 0xd1, 0xf5, 0x5b, 0xd3, 0x7b, 0xc3, 0x56,
            0x11, 0xdf, 0xbc, 0x7a, 0x97, 0x70, 0x32, 0x4b, 0x3c, 0x84, 0x05, 0x71,
        ]
    }

    #[test]
    fn test_cose_key_to_pkcs8_rejects_other_algorithms() {
        let mut cose_key = private_key_for_testing();
        cose_key.alg = Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::EdDSA));

        assert!(matches!(
            cose_key_to_pkcs8(&cose_key),
            Err(CoseKeyToPkcs8Error::FailedToExtractPrivateKeyFromCoseKey)
        ));
    }

    #[test]
    fn test_pkcs8_to_cose_key_rejects_other_curves() {
        // Ed25519 private key in PKCS#8 DER, from RFC 8410 section 10.3.
        let ed25519 = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20, 0xd4, 0xee, 0x72, 0xdb, 0xf9, 0x13, 0x58, 0x4a, 0xd5, 0xb6, 0xd8, 0xf1,
            0xf7, 0x69, 0xf8, 0xad, 0x3a, 0xfe, 0x7c, 0x28, 0xcb, 0xf1, 0xd4, 0xfb, 0xe0, 0x97,
            0xa8, 0x8f, 0x44, 0x75, 0x58, 0x42,
        ];

        assert!(pkcs8_to_cose_key(&ed25519).is_err());
    }

    #[test]
    fn test_pkcs8_to_cose_key_and_back() {
        let pkcs8 = pkcs8_key_for_testing();

        let cose_key = pkcs8_to_cose_key(&pkcs8).expect("PKCS8 to CoseKey failed");
        let pkcs8_2 = cose_key_to_pkcs8(&cose_key).expect("CoseKey to PKCS8 failed");

        assert_eq!(pkcs8, pkcs8_2);
    }

    /// RFC 6979 §A.2.6 P-384 key, as stored in the vault (PKCS#8 DER).
    fn p384_pkcs8_key_for_testing() -> Vec<u8> {
        let scalar = hex_to_array(
            "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba\
             9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
        );
        p384_primitives::SigningKey::from_bytes(&scalar)
            .unwrap()
            .to_pkcs8_der()
            .unwrap()
            .to_vec()
    }

    /// RFC 6979 §A.2.7 P-521 key, as stored in the vault (PKCS#8 DER).
    fn p521_pkcs8_key_for_testing() -> Vec<u8> {
        let scalar = hex_to_array(
            "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75\
             caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b8\
             3538",
        );
        p521_primitives::SigningKey::from_bytes(&scalar)
            .unwrap()
            .to_pkcs8_der()
            .unwrap()
            .to_vec()
    }

    /// Seed taken from https://www.ietf.org/archive/id/draft-ietf-lamps-dilithium-certificates-07.html#appendix-C.1-3.
    const MLDSA_KEY_SEED: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    fn ml_dsa_44_key_for_testing() -> Vec<u8> {
        ml_dsa_44_primitives::SigningKey::from_seed(&hex_to_array(MLDSA_KEY_SEED))
            .to_pkcs8_der()
            .unwrap()
            .to_vec()
    }
    fn ml_dsa_65_key_for_testing() -> Vec<u8> {
        ml_dsa_65_primitives::SigningKey::from_seed(&hex_to_array(MLDSA_KEY_SEED))
            .to_pkcs8_der()
            .unwrap()
            .to_vec()
    }
    fn ml_dsa_87_key_for_testing() -> Vec<u8> {
        ml_dsa_87_primitives::SigningKey::from_seed(&hex_to_array(MLDSA_KEY_SEED))
            .to_pkcs8_der()
            .unwrap()
            .to_vec()
    }

    fn hex_to_array<const N: usize>(hex: &str) -> [u8; N] {
        let hex: String = hex.split_whitespace().collect();
        hex.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()
    }

    #[test]
    fn test_p384_pkcs8_to_cose_key_and_back() {
        let pkcs8 = p384_pkcs8_key_for_testing();

        let cose_key = pkcs8_to_cose_key(&pkcs8).expect("PKCS8 to CoseKey failed");
        assert_eq!(
            cose_key.alg,
            Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ES384))
        );
        assert_eq!(
            algorithm_for_cose_key(&cose_key),
            Some(PasskeyAlgorithm::Ecdsa(Curve::P384))
        );
        assert_eq!(
            ec2_param(&cose_key, iana::Ec2KeyParameter::X),
            Some(&Value::Bytes(
                hex_to_array::<48>(
                    "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e\
                     06aae5286b300c64def8f0ea9055866064a254515480bc13"
                )
                .to_vec()
            ))
        );

        let pkcs8_2 = cose_key_to_pkcs8(&cose_key).expect("CoseKey to PKCS8 failed");
        assert_eq!(pkcs8, pkcs8_2);
    }

    #[test]
    fn test_p521_pkcs8_to_cose_key_and_back() {
        let pkcs8 = p521_pkcs8_key_for_testing();

        let cose_key = pkcs8_to_cose_key(&pkcs8).expect("PKCS8 to CoseKey failed");
        assert_eq!(
            cose_key.alg,
            Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ES512))
        );
        assert_eq!(
            algorithm_for_cose_key(&cose_key),
            Some(PasskeyAlgorithm::Ecdsa(Curve::P521))
        );
        assert_eq!(
            ec2_param(&cose_key, iana::Ec2KeyParameter::X),
            Some(&Value::Bytes(
                hex_to_array::<66>(
                    "01894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5bcd\
                     371123d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f50\
                     23a4"
                )
                .to_vec()
            ))
        );

        let pkcs8_2 = cose_key_to_pkcs8(&cose_key).expect("CoseKey to PKCS8 failed");
        assert_eq!(pkcs8, pkcs8_2);
    }

    fn akp_param(cose_key: &CoseKey, param: iana::AkpKeyParameter) -> Option<&Value> {
        cose_key
            .params
            .iter()
            .find(|(label, _)| *label == Label::Int(param.to_i64()))
            .map(|(_, value)| value)
    }

    #[test]
    fn test_ml_dsa_44_pkcs8_to_cose_key_and_back() {
        let pkcs8 = ml_dsa_44_key_for_testing();
        let signing_key = ml_dsa_44_primitives::SigningKey::from_pkcs8_der(&pkcs8).unwrap();

        let cose_key = pkcs8_to_cose_key(&pkcs8).expect("PKCS8 to CoseKey failed");
        assert_eq!(
            cose_key.kty,
            coset::RegisteredLabel::Assigned(iana::KeyType::AKP)
        );
        assert_eq!(
            cose_key.alg,
            Some(RegisteredLabelWithPrivate::Assigned(ML_DSA_44))
        );
        assert_eq!(
            algorithm_for_cose_key(&cose_key),
            Some(PasskeyAlgorithm::MlDsa44)
        );
        assert_eq!(
            akp_param(&cose_key, iana::AkpKeyParameter::Pub),
            Some(&Value::Bytes(signing_key.verifying_key().to_bytes()))
        );
        assert_eq!(
            akp_param(&cose_key, iana::AkpKeyParameter::Priv),
            Some(&Value::Bytes(hex_to_array::<32>(MLDSA_KEY_SEED).to_vec()))
        );

        let pkcs8_2 = cose_key_to_pkcs8(&cose_key).expect("CoseKey to PKCS8 failed");
        assert_eq!(pkcs8, pkcs8_2);
    }

    #[test]
    fn test_ml_dsa_65_pkcs8_to_cose_key_and_back() {
        let pkcs8 = ml_dsa_65_key_for_testing();
        let signing_key = ml_dsa_65_primitives::SigningKey::from_pkcs8_der(&pkcs8).unwrap();

        let cose_key = pkcs8_to_cose_key(&pkcs8).expect("PKCS8 to CoseKey failed");
        assert_eq!(
            cose_key.kty,
            coset::RegisteredLabel::Assigned(iana::KeyType::AKP)
        );
        assert_eq!(
            cose_key.alg,
            Some(RegisteredLabelWithPrivate::Assigned(
                iana::Algorithm::ML_DSA_65
            ))
        );
        assert_eq!(
            algorithm_for_cose_key(&cose_key),
            Some(PasskeyAlgorithm::MlDsa65)
        );
        assert_eq!(
            akp_param(&cose_key, iana::AkpKeyParameter::Pub),
            Some(&Value::Bytes(signing_key.verifying_key().to_bytes()))
        );
        assert_eq!(
            akp_param(&cose_key, iana::AkpKeyParameter::Priv),
            Some(&Value::Bytes(hex_to_array::<32>(MLDSA_KEY_SEED).to_vec()))
        );

        let pkcs8_2 = cose_key_to_pkcs8(&cose_key).expect("CoseKey to PKCS8 failed");
        assert_eq!(pkcs8, pkcs8_2);
    }

    #[test]
    fn test_ml_dsa_87_pkcs8_to_cose_key_and_back() {
        let pkcs8 = ml_dsa_87_key_for_testing();
        let signing_key = ml_dsa_87_primitives::SigningKey::from_pkcs8_der(&pkcs8).unwrap();

        let cose_key = pkcs8_to_cose_key(&pkcs8).expect("PKCS8 to CoseKey failed");
        assert_eq!(
            cose_key.kty,
            coset::RegisteredLabel::Assigned(iana::KeyType::AKP)
        );
        assert_eq!(
            cose_key.alg,
            Some(RegisteredLabelWithPrivate::Assigned(
                iana::Algorithm::ML_DSA_87
            ))
        );
        assert_eq!(
            algorithm_for_cose_key(&cose_key),
            Some(PasskeyAlgorithm::MlDsa87)
        );
        assert_eq!(
            akp_param(&cose_key, iana::AkpKeyParameter::Pub),
            Some(&Value::Bytes(signing_key.verifying_key().to_bytes()))
        );
        assert_eq!(
            akp_param(&cose_key, iana::AkpKeyParameter::Priv),
            Some(&Value::Bytes(hex_to_array::<32>(MLDSA_KEY_SEED).to_vec()))
        );

        let pkcs8_2 = cose_key_to_pkcs8(&cose_key).expect("CoseKey to PKCS8 failed");
        assert_eq!(pkcs8, pkcs8_2);
    }

    #[test]
    fn test_ml_dsa_der_from_cose_key_matches_spki() {
        let key = BitwardenFidoCrypto.generate_key(ML_DSA_44).unwrap();
        let signing_key =
            ml_dsa_44_primitives::SigningKey::from_pkcs8_der(&key.to_pkcs8().unwrap())
                .expect("expected an ML-DSA-44 key");
        let der = RustCryptoPublicKey::der_from_cose_key(&key.public_key().to_cose_key()).unwrap();
        assert_eq!(der, signing_key.verifying_key().to_spki_der().unwrap());

        let key = BitwardenFidoCrypto
            .generate_key(iana::Algorithm::ML_DSA_65)
            .unwrap();
        let signing_key =
            ml_dsa_65_primitives::SigningKey::from_pkcs8_der(&key.to_pkcs8().unwrap())
                .expect("expected an ML-DSA-65 key");
        let der = RustCryptoPublicKey::der_from_cose_key(&key.public_key().to_cose_key()).unwrap();
        assert_eq!(der, signing_key.verifying_key().to_spki_der().unwrap());

        let key = BitwardenFidoCrypto
            .generate_key(iana::Algorithm::ML_DSA_87)
            .unwrap();
        let signing_key =
            ml_dsa_87_primitives::SigningKey::from_pkcs8_der(&key.to_pkcs8().unwrap())
                .expect("expected an ML-DSA-87 key");
        let der = RustCryptoPublicKey::der_from_cose_key(&key.public_key().to_cose_key()).unwrap();
        assert_eq!(der, signing_key.verifying_key().to_spki_der().unwrap());
    }

    /// Signatures made by passkey-rs verify with the SDK's own ML-DSA implementation.
    #[test]
    fn test_ml_dsa_signatures_verify_with_crypto_primitives() {
        let message = b"authenticator data || client data hash";

        let mut key = RustCryptoSecretKey::from_pkcs8(&ml_dsa_44_key_for_testing()).unwrap();
        let signature = key.sign(message);
        ml_dsa_44_primitives::SigningKey::from_pkcs8_der(&ml_dsa_44_key_for_testing())
            .unwrap()
            .verifying_key()
            .verify(message, &signature)
            .expect("ML-DSA-44 signature verifies");

        let mut key = RustCryptoSecretKey::from_pkcs8(&ml_dsa_65_key_for_testing()).unwrap();
        let signature = key.sign(message);
        ml_dsa_65_primitives::SigningKey::from_pkcs8_der(&ml_dsa_65_key_for_testing())
            .unwrap()
            .verifying_key()
            .verify(message, &signature)
            .expect("ML-DSA-65 signature verifies");

        let mut key = RustCryptoSecretKey::from_pkcs8(&ml_dsa_87_key_for_testing()).unwrap();
        let signature = key.sign(message);
        ml_dsa_87_primitives::SigningKey::from_pkcs8_der(&ml_dsa_87_key_for_testing())
            .unwrap()
            .verifying_key()
            .verify(message, &signature)
            .expect("ML-DSA-87 signature verifies");
    }

    #[test]
    fn test_passkey_algorithm_from_cose_algorithm() {
        for (cose, expected) in [
            (
                iana::Algorithm::ES256,
                Some(PasskeyAlgorithm::Ecdsa(Curve::P256)),
            ),
            (
                iana::Algorithm::ESP256,
                Some(PasskeyAlgorithm::Ecdsa(Curve::P256)),
            ),
            (
                iana::Algorithm::ES384,
                Some(PasskeyAlgorithm::Ecdsa(Curve::P384)),
            ),
            (
                iana::Algorithm::ESP384,
                Some(PasskeyAlgorithm::Ecdsa(Curve::P384)),
            ),
            (
                iana::Algorithm::ES512,
                Some(PasskeyAlgorithm::Ecdsa(Curve::P521)),
            ),
            (
                iana::Algorithm::ESP512,
                Some(PasskeyAlgorithm::Ecdsa(Curve::P521)),
            ),
            (ML_DSA_44, Some(PasskeyAlgorithm::MlDsa44)),
            (iana::Algorithm::ML_DSA_65, Some(PasskeyAlgorithm::MlDsa65)),
            (iana::Algorithm::ML_DSA_87, Some(PasskeyAlgorithm::MlDsa87)),
            (iana::Algorithm::EdDSA, None),
            (iana::Algorithm::RS256, None),
        ] {
            assert_eq!(
                PasskeyAlgorithm::from_cose_algorithm(cose),
                expected,
                "{cose:?}"
            );
        }
    }

    #[test]
    fn test_every_supported_algorithm_maps_to_a_passkey_algorithm() {
        for algorithm in SUPPORTED_ALGORITHMS {
            assert!(
                PasskeyAlgorithm::from_cose_algorithm(algorithm).is_some(),
                "{algorithm:?}"
            );
        }
    }

    /// The `keyAlgorithm` and `keyCurve` strings stored in the vault, which clients read back.
    #[test]
    fn test_passkey_algorithm_vault_strings() {
        for (algorithm, key_algorithm, key_curve) in [
            (PasskeyAlgorithm::Ecdsa(Curve::P256), "ECDSA", "P-256"),
            (PasskeyAlgorithm::Ecdsa(Curve::P384), "ECDSA", "P-384"),
            (PasskeyAlgorithm::Ecdsa(Curve::P521), "ECDSA", "P-521"),
            (PasskeyAlgorithm::MlDsa44, "ML-DSA-44", ""),
            (PasskeyAlgorithm::MlDsa65, "ML-DSA-65", ""),
            (PasskeyAlgorithm::MlDsa87, "ML-DSA-87", ""),
        ] {
            assert_eq!(algorithm.key_algorithm(), key_algorithm);
            assert_eq!(algorithm.key_curve(), key_curve);
        }
    }

    #[test]
    fn test_p256_key_curve() {
        let cose_key = pkcs8_to_cose_key(&pkcs8_key_for_testing()).unwrap();
        assert_eq!(
            algorithm_for_cose_key(&cose_key),
            Some(PasskeyAlgorithm::Ecdsa(Curve::P256))
        );
    }

    #[test]
    fn test_p384_cose_key_with_wrong_public_key_is_rejected() {
        let mut cose_key = pkcs8_to_cose_key(&p384_pkcs8_key_for_testing()).unwrap();
        let other = BitwardenFidoCrypto
            .generate_key(iana::Algorithm::ES384)
            .unwrap()
            .to_cose_key();
        let x = iana::Ec2KeyParameter::X.to_i64();
        let y = iana::Ec2KeyParameter::Y.to_i64();
        for (label, value) in cose_key.params.iter_mut() {
            if *label == Label::Int(x) || *label == Label::Int(y) {
                let (_, other_value) = other.params.iter().find(|(l, _)| l == label).unwrap();
                *value = other_value.clone();
            }
        }

        assert!(matches!(
            RustCryptoSecretKey::from_cose_key(&cose_key),
            Err(CoseKeyConversionError::InvalidCredential)
        ));
    }

    #[test]
    fn test_p384_cose_key_with_p256_curve_is_rejected() {
        let mut cose_key = pkcs8_to_cose_key(&p384_pkcs8_key_for_testing()).unwrap();
        let crv = iana::Ec2KeyParameter::Crv.to_i64();
        for (label, value) in cose_key.params.iter_mut() {
            if *label == Label::Int(crv) {
                *value = Value::from(iana::EllipticCurve::P_256.to_i64());
            }
        }

        assert!(cose_key_to_pkcs8(&cose_key).is_err());
    }

    #[test]
    fn test_p521_cose_key_with_wrong_public_key_is_rejected() {
        let mut cose_key = pkcs8_to_cose_key(&p521_pkcs8_key_for_testing()).unwrap();
        let other = BitwardenFidoCrypto
            .generate_key(iana::Algorithm::ES512)
            .unwrap()
            .to_cose_key();
        let x = iana::Ec2KeyParameter::X.to_i64();
        let y = iana::Ec2KeyParameter::Y.to_i64();
        for (label, value) in cose_key.params.iter_mut() {
            if *label == Label::Int(x) || *label == Label::Int(y) {
                let (_, other_value) = other.params.iter().find(|(l, _)| l == label).unwrap();
                *value = other_value.clone();
            }
        }

        assert!(matches!(
            RustCryptoSecretKey::from_cose_key(&cose_key),
            Err(CoseKeyConversionError::InvalidCredential)
        ));
    }

    #[test]
    fn test_p521_cose_key_with_p384_curve_is_rejected() {
        let mut cose_key = pkcs8_to_cose_key(&p521_pkcs8_key_for_testing()).unwrap();
        let crv = iana::Ec2KeyParameter::Crv.to_i64();
        for (label, value) in cose_key.params.iter_mut() {
            if *label == Label::Int(crv) {
                *value = Value::from(iana::EllipticCurve::P_384.to_i64());
            }
        }

        assert!(cose_key_to_pkcs8(&cose_key).is_err());
    }

    #[test]
    fn test_sign_and_verify_with_every_supported_algorithm() {
        for algorithm in SUPPORTED_ALGORITHMS {
            let mut key = BitwardenFidoCrypto.generate_key(algorithm).unwrap();
            let cose_key = key.to_cose_key();
            assert_eq!(
                cose_key.alg,
                Some(RegisteredLabelWithPrivate::Assigned(algorithm))
            );

            // The stored form round-trips.
            let reloaded = RustCryptoSecretKey::from_cose_key(&cose_key).unwrap();
            assert_eq!(reloaded.to_cose_key(), cose_key);

            let signature = key.sign(b"message");
            let public_key = key.public_key();
            public_key.verify(b"message", &signature).unwrap();
            assert!(public_key.verify(b"other", &signature).is_err());

            // The public COSE key converts to SPKI DER for the attestation response.
            let der = RustCryptoPublicKey::der_from_cose_key(&public_key.to_cose_key()).unwrap();
            assert!(!der.is_empty());
        }
    }

    #[test]
    fn test_p384_der_from_cose_key_matches_spki() {
        let key = BitwardenFidoCrypto
            .generate_key(iana::Algorithm::ES384)
            .unwrap();
        let signing_key = p384_primitives::SigningKey::from_pkcs8_der(&key.to_pkcs8().unwrap())
            .expect("expected a P-384 key");

        let der = RustCryptoPublicKey::der_from_cose_key(&key.public_key().to_cose_key()).unwrap();
        assert_eq!(der, signing_key.verifying_key().to_spki_der().unwrap());
    }

    #[test]
    fn test_p521_der_from_cose_key_matches_spki() {
        let key = BitwardenFidoCrypto
            .generate_key(iana::Algorithm::ES512)
            .unwrap();
        let signing_key = p521_primitives::SigningKey::from_pkcs8_der(&key.to_pkcs8().unwrap())
            .expect("expected a P-521 key");

        let der = RustCryptoPublicKey::der_from_cose_key(&key.public_key().to_cose_key()).unwrap();
        assert_eq!(der, signing_key.verifying_key().to_spki_der().unwrap());
    }

    #[test]
    fn test_generate_key_rejects_unsupported_algorithms() {
        assert!(
            BitwardenFidoCrypto
                .generate_key(iana::Algorithm::EdDSA)
                .is_err()
        );
    }
}
