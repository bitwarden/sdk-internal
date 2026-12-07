//! The cryptographic backend used by the passkey-rs authenticator, and conversions between the
//! COSE keys passkey-rs uses and the PKCS#8 keys stored in the vault.

use std::ops::RangeInclusive;

use bitwarden_crypto_primitives::{p256 as p256_primitives, p384 as p384_primitives};
use coset::{
    CoseKey, CoseKeyBuilder, Label, RegisteredLabel, RegisteredLabelWithPrivate,
    cbor::Value,
    iana::{self, EnumI64},
};
use passkey::crypto::{
    CoseKeyConversionError, CryptoBackend, Pkcs8, PublicKeyT, SecretKeyT,
    rng::RngBackend,
    rust_crypto::{RustCryptoPublicKey, RustCryptoSecretKey, RustCryptoSha2},
};
use rand::{Rng, RngExt};
use thiserror::Error;

/// Signing algorithms the authenticator supports, in order of preference when the relying party
/// does not express one.
pub(crate) const SUPPORTED_ALGORITHMS: [iana::Algorithm; 2] =
    [iana::Algorithm::ES256, iana::Algorithm::ES384];

/// The `keyCurve` stored in the vault for a passkey created with `algorithm`.
pub(crate) fn key_curve_for_algorithm(algorithm: iana::Algorithm) -> Option<&'static str> {
    match algorithm {
        iana::Algorithm::ES256 | iana::Algorithm::ESP256 => Some("P-256"),
        iana::Algorithm::ES384 => Some("P-384"),
        _ => None,
    }
}

/// The `keyCurve` stored in the vault for a passkey with the given COSE key.
pub(crate) fn key_curve_for_cose_key(cose_key: &CoseKey) -> Option<&'static str> {
    match cose_key.alg {
        Some(RegisteredLabelWithPrivate::Assigned(alg)) => key_curve_for_algorithm(alg),
        _ => None,
    }
}

/// [CryptoBackend] for the Bitwarden authenticator.
///
/// Keys are generated with [bitwarden_crypto_primitives]. Other randomness comes from
/// [bitwarden_random], the SDK's single source of randomness. Only ECDSA keys on P-256 (ES256) and
/// P-384 (ES384) are offered, because the vault stores passkeys as ECDSA keys.
pub(crate) struct BitwardenFidoCrypto;

impl CryptoBackend for BitwardenFidoCrypto {
    type Rng = BitwardenFidoRng;
    type Sha256 = RustCryptoSha2;
    type SecretKey = BitwardenFidoSecretKey;

    fn enumerate_algorithms(&self) -> Vec<iana::Algorithm> {
        SUPPORTED_ALGORITHMS.to_vec()
    }

    fn generate_key(
        &self,
        algorithm: iana::Algorithm,
    ) -> Result<Self::SecretKey, passkey::crypto::Error> {
        match algorithm {
            iana::Algorithm::ES256 | iana::Algorithm::ESP256 => {
                let pkcs8 = p256_primitives::SecretKey::generate().to_pkcs8_der()?;
                Ok(BitwardenFidoSecretKey::P256(
                    RustCryptoSecretKey::from_pkcs8(&pkcs8)?,
                ))
            }
            iana::Algorithm::ES384 => Ok(BitwardenFidoSecretKey::P384(
                p384_primitives::SigningKey::generate(),
            )),
            _ => Err(Box::new(UnsupportedAlgorithmError)),
        }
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

/// A passkey's ECDSA private key.
///
/// P-256 keys use passkey-rs' RustCrypto implementation. passkey-rs has no P-384 support, so P-384
/// keys are implemented here with [bitwarden_crypto_primitives].
pub(crate) enum BitwardenFidoSecretKey {
    P256(RustCryptoSecretKey),
    P384(p384_primitives::SigningKey),
}

/// The public key of a [BitwardenFidoSecretKey].
pub(crate) enum BitwardenFidoPublicKey {
    P256(RustCryptoPublicKey),
    P384(p384_primitives::VerifyingKey),
}

fn cose_algorithm(cose_key: &CoseKey) -> Result<iana::Algorithm, CoseKeyConversionError> {
    match cose_key.alg {
        Some(RegisteredLabelWithPrivate::Assigned(alg)) => Ok(alg),
        _ => Err(CoseKeyConversionError::UnsupportedAlgorithm),
    }
}

fn ec2_param(cose_key: &CoseKey, param: iana::Ec2KeyParameter) -> Option<&Value> {
    cose_key
        .params
        .iter()
        .find(|(label, _)| *label == Label::Int(param.to_i64()))
        .map(|(_, value)| value)
}

/// Returns the `param` byte string of a P-384 EC2 key, checking it is a field element.
fn p384_coordinate(
    cose_key: &CoseKey,
    param: iana::Ec2KeyParameter,
) -> Result<&[u8], CoseKeyConversionError> {
    match ec2_param(cose_key, param) {
        Some(Value::Bytes(bytes)) if bytes.len() == p384_primitives::SCALAR_LEN => Ok(bytes),
        _ => Err(CoseKeyConversionError::InvalidCredential),
    }
}

/// Checks that `cose_key` is an EC2 key on P-384 and returns its public point.
fn p384_public_key(
    cose_key: &CoseKey,
) -> Result<p384_primitives::VerifyingKey, CoseKeyConversionError> {
    let crv = ec2_param(cose_key, iana::Ec2KeyParameter::Crv)
        .and_then(Value::as_integer)
        .and_then(|crv| i64::try_from(crv).ok());
    if cose_key.kty != RegisteredLabel::Assigned(iana::KeyType::EC2)
        || crv != Some(iana::EllipticCurve::P_384.to_i64())
    {
        return Err(CoseKeyConversionError::InvalidCredential);
    }

    let mut sec1 = Vec::with_capacity(p384_primitives::SEC1_UNCOMPRESSED_LEN);
    sec1.push(0x04);
    sec1.extend_from_slice(p384_coordinate(cose_key, iana::Ec2KeyParameter::X)?);
    sec1.extend_from_slice(p384_coordinate(cose_key, iana::Ec2KeyParameter::Y)?);
    p384_primitives::VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|_| CoseKeyConversionError::InvalidCredential)
}

fn p384_cose_key_builder(public_key: &p384_primitives::VerifyingKey) -> CoseKeyBuilder {
    let sec1 = public_key.to_sec1_uncompressed();
    let (x, y) = sec1[1..].split_at(p384_primitives::SCALAR_LEN);
    CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_384, x.to_vec(), y.to_vec())
        .algorithm(iana::Algorithm::ES384)
}

impl SecretKeyT for BitwardenFidoSecretKey {
    type PublicKey = BitwardenFidoPublicKey;

    fn from_cose_key(cose_key: &CoseKey) -> Result<Self, CoseKeyConversionError> {
        match cose_algorithm(cose_key)? {
            iana::Algorithm::ES256 | iana::Algorithm::ESP256 => {
                RustCryptoSecretKey::from_cose_key(cose_key).map(Self::P256)
            }
            iana::Algorithm::ES384 => {
                let public_key = p384_public_key(cose_key)?;
                let d: &[u8; p384_primitives::SCALAR_LEN] =
                    p384_coordinate(cose_key, iana::Ec2KeyParameter::D)?
                        .try_into()
                        .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                let secret_key = p384_primitives::SigningKey::from_bytes(d)
                    .map_err(|_| CoseKeyConversionError::InvalidCredential)?;
                if secret_key.verifying_key() != public_key {
                    return Err(CoseKeyConversionError::InvalidCredential);
                }
                Ok(Self::P384(secret_key))
            }
            _ => Err(CoseKeyConversionError::UnsupportedAlgorithm),
        }
    }

    fn sign(&mut self, target: &[u8]) -> Vec<u8> {
        match self {
            Self::P256(key) => key.sign(target),
            Self::P384(key) => key.sign_der(target),
        }
    }

    fn public_key(&self) -> Self::PublicKey {
        match self {
            Self::P256(key) => BitwardenFidoPublicKey::P256(key.public_key()),
            Self::P384(key) => BitwardenFidoPublicKey::P384(key.verifying_key()),
        }
    }

    fn to_cose_key(&self) -> CoseKey {
        match self {
            Self::P256(key) => key.to_cose_key(),
            Self::P384(key) => p384_cose_key_builder(&key.verifying_key())
                .param(
                    iana::Ec2KeyParameter::D.to_i64(),
                    Value::Bytes(key.to_bytes().to_vec()),
                )
                .build(),
        }
    }
}

impl Pkcs8 for BitwardenFidoSecretKey {
    fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, passkey::crypto::Error> {
        if let Ok(key) = p384_primitives::SigningKey::from_pkcs8_der(pkcs8) {
            return Ok(Self::P384(key));
        }
        // Only hand P-256 keys to passkey-rs, which would also accept other key types.
        p256_primitives::SecretKey::from_pkcs8_der(pkcs8)?;
        RustCryptoSecretKey::from_pkcs8(pkcs8).map(Self::P256)
    }

    fn to_pkcs8(&self) -> Result<Vec<u8>, passkey::crypto::Error> {
        match self {
            Self::P256(key) => key.to_pkcs8(),
            Self::P384(key) => Ok(key.to_pkcs8_der()?.to_vec()),
        }
    }
}

impl PublicKeyT for BitwardenFidoPublicKey {
    fn verify(&self, target: &[u8], signature: &[u8]) -> Result<(), passkey::crypto::Error> {
        match self {
            Self::P256(key) => key.verify(target, signature),
            Self::P384(key) => Ok(key.verify_der(target, signature)?),
        }
    }

    fn der_from_cose_key(cose_key: &CoseKey) -> Result<Vec<u8>, CoseKeyConversionError> {
        match cose_algorithm(cose_key)? {
            iana::Algorithm::ES256 | iana::Algorithm::ESP256 => {
                RustCryptoPublicKey::der_from_cose_key(cose_key)
            }
            iana::Algorithm::ES384 => p384_public_key(cose_key)?
                .to_spki_der()
                .map_err(|_| CoseKeyConversionError::InvalidCredential),
            _ => Err(CoseKeyConversionError::UnsupportedAlgorithm),
        }
    }

    fn to_cose_key(&self) -> CoseKey {
        match self {
            Self::P256(key) => key.to_cose_key(),
            Self::P384(key) => p384_cose_key_builder(key).build(),
        }
    }
}

#[derive(Debug, Error)]
pub enum CoseKeyToPkcs8Error {
    #[error("Failed to extract private key from cose_key")]
    FailedToExtractPrivateKeyFromCoseKey,
    #[error("Failed to convert private key to PKCS#8")]
    FailedToConvertPrivateKeyToPkcs8,
}

pub(crate) fn cose_key_to_pkcs8(cose_key: &CoseKey) -> Result<Vec<u8>, CoseKeyToPkcs8Error> {
    let secret_key = BitwardenFidoSecretKey::from_cose_key(cose_key).map_err(|error| {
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

pub fn pkcs8_to_cose_key(secret_key: &[u8]) -> Result<CoseKey, PrivateKeyFromSecretKeyError> {
    let secret_key = BitwardenFidoSecretKey::from_pkcs8(secret_key).map_err(|error| {
        tracing::error!(%error, "Stored passkey is not a P-256 or P-384 key.");
        PrivateKeyFromSecretKeyError
    })?;

    Ok(secret_key.to_cose_key())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(key_curve_for_cose_key(&cose_key), Some("P-384"));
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
    fn test_p256_key_curve() {
        let cose_key = pkcs8_to_cose_key(&pkcs8_key_for_testing()).unwrap();
        assert_eq!(key_curve_for_cose_key(&cose_key), Some("P-256"));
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
            BitwardenFidoSecretKey::from_cose_key(&cose_key),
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
    fn test_sign_and_verify_with_every_supported_algorithm() {
        for algorithm in SUPPORTED_ALGORITHMS {
            let mut key = BitwardenFidoCrypto.generate_key(algorithm).unwrap();
            let cose_key = key.to_cose_key();
            assert_eq!(
                cose_key.alg,
                Some(RegisteredLabelWithPrivate::Assigned(algorithm))
            );

            // The stored form round-trips.
            let reloaded = BitwardenFidoSecretKey::from_cose_key(&cose_key).unwrap();
            assert_eq!(reloaded.to_cose_key(), cose_key);

            let signature = key.sign(b"message");
            let public_key = key.public_key();
            public_key.verify(b"message", &signature).unwrap();
            assert!(public_key.verify(b"other", &signature).is_err());

            // The public COSE key converts to SPKI DER for the attestation response.
            let der = BitwardenFidoPublicKey::der_from_cose_key(&public_key.to_cose_key()).unwrap();
            assert!(!der.is_empty());
        }
    }

    #[test]
    fn test_p384_der_from_cose_key_matches_spki() {
        let key = BitwardenFidoCrypto
            .generate_key(iana::Algorithm::ES384)
            .unwrap();
        let BitwardenFidoSecretKey::P384(signing_key) = &key else {
            panic!("expected a P-384 key");
        };

        let der =
            BitwardenFidoPublicKey::der_from_cose_key(&key.public_key().to_cose_key()).unwrap();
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
