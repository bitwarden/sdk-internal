//! Login credential conversion
//!
//! Handles conversion between internal [Login] and credential exchange [BasicAuthCredential] and
//! [PasskeyCredential].

use bitwarden_core::MissingFieldError;
use bitwarden_crypto_primitives::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use bitwarden_fido::{Curve, InvalidGuidError, PasskeyAlgorithm, string_to_guid_bytes};
use bitwarden_vault::{FieldType, Totp, TotpAlgorithm};
use chrono::{DateTime, Utc};
use credential_exchange_format::{
    AndroidAppIdCredential, B64Url, BasicAuthCredential, CredentialScope,
    GeneratedPasswordCredential, NotB64UrlEncoded, OTPHashAlgorithm, PasskeyCredential,
    TotpCredential,
};
use pkcs8::{ObjectIdentifier, PrivateKeyInfoRef};
use thiserror::Error;

use crate::{Fido2Credential, Field, Login, LoginUri};

/// Prefix that indicates the URL is an Android app scheme.
const ANDROID_APP_SCHEME: &str = "androidapp://";

/// Name of the hidden custom field used to preserve a [GeneratedPasswordCredential] that conflicts
/// with the [BasicAuthCredential] password.
const GENERATED_PASSWORD_FIELD_NAME: &str = "Generated Password";

/// `id-ecPublicKey` (RFC 5480), the PKCS#8 algorithm for every elliptic curve key.
const ID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// `secp256r1` named curve (RFC 5480), stored as `P-256`.
const SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// `secp384r1` named curve (RFC 5480), stored as `P-384`.
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// `secp521r1` named curve (RFC 5480), stored as `P-521`.
const SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
/// `id-ml-dsa-44` (RFC 9881), stored as `ML-DSA-44`.
const ID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
/// `id-ml-dsa-65` (RFC 9881), stored as `ML-DSA-65`.
const ID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
/// `id-ml-dsa-87` (RFC 9881), stored as `ML-DSA-87`.
const ID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

/// Convert CXF OTPHashAlgorithm to Bitwarden's TotpAlgorithm
/// Handles standard algorithms and special cases like Steam
fn convert_otp_algorithm(algorithm: &OTPHashAlgorithm) -> TotpAlgorithm {
    match algorithm {
        OTPHashAlgorithm::Sha1 => TotpAlgorithm::Sha1,
        OTPHashAlgorithm::Sha256 => TotpAlgorithm::Sha256,
        OTPHashAlgorithm::Sha512 => TotpAlgorithm::Sha512,
        OTPHashAlgorithm::Unknown(algo) if algo == "steam" => TotpAlgorithm::Steam,
        OTPHashAlgorithm::Unknown(_) | _ => TotpAlgorithm::Sha1, /* Default to SHA1 for unknown
                                                                  * algorithms */
    }
}

/// Convert CXF TotpCredential to Bitwarden's Totp struct
/// This ensures we use the exact same encoding and formatting as Bitwarden's core implementation
fn totp_credential_to_totp(cxf_totp: &TotpCredential) -> Totp {
    let algorithm = convert_otp_algorithm(&cxf_totp.algorithm);

    let secret_bytes: Vec<u8> = cxf_totp.secret.clone().into();

    Totp {
        account: cxf_totp.username.clone(),
        algorithm,
        digits: cxf_totp.digits as u32,
        issuer: cxf_totp.issuer.clone(),
        period: cxf_totp.period as u32,
        secret: secret_bytes,
    }
}

/// Convert CXF login related credentials to a Bitwarden [Login].
///
/// Returns the login together with any additional custom fields that should be added to the
/// cipher, e.g. a generated password that conflicts with the basic auth password.
pub(super) fn to_login(
    creation_date: DateTime<Utc>,
    basic_auth: Option<&BasicAuthCredential>,
    passkey: Option<&PasskeyCredential>,
    totp: Option<&TotpCredential>,
    generated_password: Option<&GeneratedPasswordCredential>,
    scope: Option<&CredentialScope>,
) -> (Login, Vec<Field>) {
    // Use basic_auth username first, fallback to non-empty passkey username
    let username = basic_auth
        .and_then(|v| v.username.clone().map(Into::into))
        .or_else(|| {
            passkey
                .filter(|p| !p.username.is_empty())
                .map(|p| p.username.clone())
        });

    // Use scope URIs first, fallback to passkey rp_id
    let login_uris = scope
        .map(to_uris)
        .or_else(|| passkey.map(|p| vec![passkey_rp_id_to_uri(&p.rp_id)]))
        .unwrap_or_default();

    let basic_auth_password = basic_auth.and_then(|v| v.password.clone().map(String::from));
    let generated_password = generated_password
        .map(|g| g.password.clone())
        .filter(|p| !p.is_empty());

    // Use non-empty basic_auth password first, fallback to the generated password. If both exist
    // and differ, preserve the generated password as a hidden custom field so it isn't lost.
    let (password, fields) = match (basic_auth_password, generated_password) {
        (Some(password), Some(generated)) if password.is_empty() => (Some(generated), vec![]),
        (Some(password), Some(generated)) if password != generated => (
            Some(password),
            vec![Field {
                name: Some(GENERATED_PASSWORD_FIELD_NAME.to_string()),
                value: Some(generated),
                r#type: FieldType::Hidden as u8,
                linked_id: None,
            }],
        ),
        (password, generated) => (password.or(generated), vec![]),
    };

    let login = Login {
        username,
        password,
        login_uris,
        totp: totp.map(|t| totp_credential_to_totp(t).to_string()),
        // A passkey whose key does not use a supported algorithm or key format (e.g. ML-DSA with
        // expanded private keys) is left out, the same way an SSH key that can't be imported is.
        // The rest of the login (username, URIs, password, TOTP) is still imported.
        fido2_credentials: passkey
            .and_then(|p| to_fido2_credential(p, creation_date).ok())
            .map(|credential| vec![credential]),
    };

    (login, fields)
}

/// Convert a CXF [PasskeyCredential] to a Bitwarden [Fido2Credential].
///
/// The PKCS#8 key is stored unchanged, labelled with the algorithm and curve read from the key.
fn to_fido2_credential(
    passkey: &PasskeyCredential,
    creation_date: DateTime<Utc>,
) -> Result<Fido2Credential, UnsupportedPasskeyKeyError> {
    let key_bytes: &[u8] = passkey.key.as_ref();
    let algorithm = passkey_algorithm(key_bytes)?;

    Ok(Fido2Credential {
        credential_id: format!("b64.{}", passkey.credential_id),
        key_type: "public-key".to_string(),
        key_algorithm: algorithm.key_algorithm().to_string(),
        key_curve: algorithm.key_curve().to_string(),
        key_value: passkey.key.to_string(),
        rp_id: passkey.rp_id.clone(),
        user_handle: Some(passkey.user_handle.to_string()),
        user_name: Some(passkey.username.clone()),
        counter: 0,
        rp_name: Some(passkey.rp_id.clone()),
        user_display_name: Some(passkey.user_display_name.clone()),
        discoverable: "true".to_string(),
        creation_date,
    })
}

/// Read the algorithm and curve to store for a passkey's PKCS#8 private key.
///
/// CXF requires passkey keys to be PKCS#8, which names the algorithm in the `AlgorithmIdentifier`.
///
/// For ECDSA, the curve is read from the EC parameters; the private key itself is not validated.
/// A key is rejected only when the identifier names an unknown algorithm or curve, because no
/// Bitwarden authenticator can sign with it. A key whose algorithm can't be read is stored as
/// `P-256`: the parser here is strict DER, and WebCrypto accepts some P-256 keys it rejects, such
/// as keys with explicit curve parameters or a version 0 key that carries a public key. Dropping
/// those would lose passkeys that work.
///
/// ML-DSA keys are parsed in full, because RFC 9881 allows three private key formats and the
/// authenticator can only sign with the seed-only one.
fn passkey_algorithm(pkcs8_der: &[u8]) -> Result<PasskeyAlgorithm, UnsupportedPasskeyKeyError> {
    let Ok(private_key_info) = PrivateKeyInfoRef::try_from(pkcs8_der) else {
        return Ok(PasskeyAlgorithm::Ecdsa(Curve::P256));
    };
    let algorithm = &private_key_info.algorithm;

    match algorithm.oid {
        ID_EC_PUBLIC_KEY => match algorithm.parameters_oid() {
            Ok(SECP256R1) | Err(_) => Ok(PasskeyAlgorithm::Ecdsa(Curve::P256)),
            Ok(SECP384R1) => Ok(PasskeyAlgorithm::Ecdsa(Curve::P384)),
            Ok(SECP521R1) => Ok(PasskeyAlgorithm::Ecdsa(Curve::P521)),
            Ok(other) => Err(UnsupportedPasskeyKeyError::Curve(other)),
        },
        ID_ML_DSA_44 => ml_dsa_44::SigningKey::from_pkcs8_der(pkcs8_der)
            .map(|_| PasskeyAlgorithm::MlDsa44)
            .map_err(|_| UnsupportedPasskeyKeyError::MlDsaKeyFormat),
        ID_ML_DSA_65 => ml_dsa_65::SigningKey::from_pkcs8_der(pkcs8_der)
            .map(|_| PasskeyAlgorithm::MlDsa65)
            .map_err(|_| UnsupportedPasskeyKeyError::MlDsaKeyFormat),
        ID_ML_DSA_87 => ml_dsa_87::SigningKey::from_pkcs8_der(pkcs8_der)
            .map(|_| PasskeyAlgorithm::MlDsa87)
            .map_err(|_| UnsupportedPasskeyKeyError::MlDsaKeyFormat),
        other => Err(UnsupportedPasskeyKeyError::Algorithm(other)),
    }
}

/// A CXF passkey key that no Bitwarden authenticator can sign with.
#[derive(Error, Debug)]
enum UnsupportedPasskeyKeyError {
    #[error(
        "Passkey key algorithm {0} is not supported, expected id-ecPublicKey, id-ml-dsa-44, \
         id-ml-dsa-65, or id-ml-dsa-87"
    )]
    Algorithm(ObjectIdentifier),
    #[error("Passkey key curve {0} is not supported, expected P-256, P-384 or P-521")]
    Curve(ObjectIdentifier),
    #[error("ML-DSA passkey key is not a seed-only PKCS#8 private key")]
    MlDsaKeyFormat,
}

/// Creates a LoginUri from a URL string
fn create_login_uri(uri: String) -> LoginUri {
    LoginUri {
        uri: Some(uri),
        r#match: None,
    }
}

/// Creates URIs from a passkey's rp_id, adding https:// prefix for domain-like strings
fn passkey_rp_id_to_uri(rp_id: &str) -> LoginUri {
    let uri = if rp_id.contains('.') && !rp_id.starts_with("http") {
        format!("https://{rp_id}")
    } else {
        rp_id.to_string()
    };
    create_login_uri(uri)
}

/// Converts a `CredentialScope` to a vector of `LoginUri` objects.
///
/// This is used for login credentials.
fn to_uris(scope: &CredentialScope) -> Vec<LoginUri> {
    let urls = scope.urls.iter().map(|u| create_login_uri(u.clone()));

    let android_apps = scope
        .android_apps
        .iter()
        .map(|a| create_login_uri(format!("{ANDROID_APP_SCHEME}{}", a.bundle_id)));

    urls.chain(android_apps).collect()
}

/// Converts a `CredentialScope` to a vector of `Field` objects.
///
/// This is used for non-login credentials.
#[allow(unused)]
pub(super) fn to_fields(scope: &CredentialScope) -> Vec<Field> {
    let urls = scope.urls.iter().enumerate().map(|(i, u)| Field {
        name: Some(format!("Url {}", i + 1)),
        value: Some(u.clone()),
        r#type: FieldType::Text as u8,
        linked_id: None,
    });

    let android_apps = scope.android_apps.iter().enumerate().map(|(i, a)| Field {
        name: Some(format!("Android App {}", i + 1)),
        value: Some(a.bundle_id.clone()),
        r#type: FieldType::Text as u8,
        linked_id: None,
    });

    urls.chain(android_apps).collect()
}

impl From<Login> for BasicAuthCredential {
    fn from(login: Login) -> Self {
        BasicAuthCredential {
            username: login.username.map(|v| v.into()),
            password: login.password.map(|v| v.into()),
        }
    }
}

impl From<Login> for CredentialScope {
    fn from(login: Login) -> Self {
        let (android_uris, urls): (Vec<_>, Vec<_>) = login
            .login_uris
            .into_iter()
            .filter_map(|u| u.uri)
            .partition(|uri| uri.starts_with(ANDROID_APP_SCHEME));

        let android_apps = android_uris
            .into_iter()
            .map(|uri| {
                let rest = uri.trim_start_matches(ANDROID_APP_SCHEME);
                AndroidAppIdCredential {
                    bundle_id: rest.to_string(),
                    certificate: None,
                    name: None,
                }
            })
            .collect();

        CredentialScope { urls, android_apps }
    }
}

#[derive(Error, Debug)]
pub enum PasskeyError {
    #[error("Counter is not zero")]
    CounterNotZero,
    #[error(transparent)]
    InvalidGuid(InvalidGuidError),
    #[error(transparent)]
    MissingField(MissingFieldError),
    #[error("Data isn't base64url encoded")]
    InvalidBase64(NotB64UrlEncoded),
}

impl TryFrom<Fido2Credential> for PasskeyCredential {
    type Error = PasskeyError;

    fn try_from(value: Fido2Credential) -> Result<Self, Self::Error> {
        if value.counter > 0 {
            return Err(PasskeyError::CounterNotZero);
        }

        Ok(PasskeyCredential {
            credential_id: string_to_guid_bytes(&value.credential_id)
                .map_err(PasskeyError::InvalidGuid)?
                .into(),
            rp_id: value.rp_id,
            username: value.user_name.unwrap_or_default(),
            user_display_name: value.user_display_name.unwrap_or_default(),
            user_handle: value
                .user_handle
                .map(|v| B64Url::try_from(v.as_str()))
                .transpose()
                .map_err(PasskeyError::InvalidBase64)?
                .ok_or(PasskeyError::MissingField(MissingFieldError("user_handle")))?,
            key: B64Url::try_from(value.key_value.as_str()).map_err(PasskeyError::InvalidBase64)?,
            fido2_extensions: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LoginUri;

    #[test]
    fn test_basic_auth() {
        let login = Login {
            username: Some("test@bitwarden.com".to_string()),
            password: Some("asdfasdfasdf".to_string()),
            login_uris: vec![LoginUri {
                uri: Some("https://vault.bitwarden.com".to_string()),
                r#match: None,
            }],
            totp: None,
            fido2_credentials: None,
        };

        let basic_auth: BasicAuthCredential = login.into();

        let username = basic_auth.username.as_ref().unwrap();
        assert_eq!(
            username.value.as_expected().unwrap().0,
            "test@bitwarden.com"
        );
        assert!(username.label.is_none());

        let password = basic_auth.password.as_ref().unwrap();
        assert_eq!(password.value.as_expected().unwrap().0, "asdfasdfasdf");
        assert!(password.label.is_none());
    }

    #[test]
    fn test_credential_scope() {
        let login = Login {
            username: None,
            password: None,
            login_uris: vec![LoginUri {
                uri: Some("https://vault.bitwarden.com".to_string()),
                r#match: None,
            }],
            totp: None,
            fido2_credentials: None,
        };

        let scope: CredentialScope = login.into();

        assert_eq!(scope.urls, vec!["https://vault.bitwarden.com".to_string()]);
    }

    #[test]
    fn test_passkey() {
        let credential = Fido2Credential {
            credential_id: "e8d88789-e916-e196-3cbd-81dafae71bbc".to_string(),
            key_type: "public-key".to_string(),
            key_algorithm: "ECDSA".to_string(),
            key_curve: "P-256".to_string(),
            key_value: "AAECAwQFBg".to_string(),
            rp_id: "123".to_string(),
            user_handle: Some("AAECAwQFBg".to_string()),
            user_name: None,
            counter: 0,
            rp_name: None,
            user_display_name: None,
            discoverable: "true".to_string(),
            creation_date: "2024-06-07T14:12:36.150Z".parse().unwrap(),
        };

        let passkey: PasskeyCredential = credential.try_into().unwrap();

        assert_eq!(passkey.credential_id.to_string(), "6NiHiekW4ZY8vYHa-ucbvA");
        assert_eq!(passkey.rp_id, "123");
        assert_eq!(passkey.username, "");
        assert_eq!(passkey.user_display_name, "");
        assert_eq!(String::from(passkey.user_handle.clone()), "AAECAwQFBg");
        assert_eq!(String::from(passkey.key.clone()), "AAECAwQFBg");
        assert!(passkey.fido2_extensions.is_none());
    }

    /// P-256 PKCS#8 private key.
    const P256_PKCS8: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPzvtWYWmIsvqqr3LsZB0K-cbjuhJSGTGziL1LksHAPShRANCAAT-vqHTyEDS9QBNNi2BNLyu6TunubJT_L3G3i7KLpEDhMD15hi24IjGBH0QylJIrvlT4JN2tdRGF436XGc-VoAl";
    /// Fixed P-384 PKCS#8 private key used as a test vector.
    const P384_PKCS8: &str = "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDB6fJVm4K7wcdxud29GqALJQuYrALw7eMAH1C7Qp0Tw2i0TOIaOioaYQJjIfbXAUYChZANiAAQeLfvlrzPDBEAfzUBQgn_rpL4_hZX2ntS7-hspGrGYn_2lwQ1_VdSLj7z4EaTvCrgkK9kBsUlbBzTm946A5xkxh7n_gXWF4aE2at5b9o0wp1uMhGPeTIkV_WISGP4GkPc";
    /// P-521 PKCS#8 private key.
    const P521_PKCS8: &str = "MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIBiLlxezD4hl-5wtsdwXmqXgR5m-B3CElgUngvpOYfGiezR-N86kj2S6Z1k6w0rtXRpuheHfqakpQnXDOa7XxO1hGhgYkDgYYABAAZBOk15WL-cOZjmGXx4AnSizE7X0o6nAodGfwIjannvX2FGLjTAoS1gnpbjmksnc3jXIjeY83g8YxPEIe0RkOFvQASUFm9hE7bjsAHsCSAnUVdbZWBTqKqOE3r_FdnZbgq04_7rQjjBKl9WDy2u8gIR7hmeDzRwxlzg_omrMC9_QdKIw";
    /// PKCS#8 `PrivateKeyInfo` for an id-ecPublicKey key on `secp256k1` (1.3.132.0.10), a curve
    /// Bitwarden can't sign with. Only the algorithm identifier is read, so the key is a
    /// placeholder.
    const SECP256K1_PKCS8: &[u8] = &[
        0x30, 0x19, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a, 0x04, 0x02, 0x30, 0x00,
    ];
    /// Ed25519 PKCS#8 private key.
    const ED25519_PKCS8: &str = "MC4CAQAwBQYDK2VwBCIEINKJlKoab7Lk3ZbcXfdFhiVLhFbuJGVzWuzWoZsXZO_F";

    fn passkey_with_key(key: &str) -> PasskeyCredential {
        PasskeyCredential {
            credential_id: B64Url::try_from("6NiHiekW4ZY8vYHa-ucbvA").unwrap(),
            rp_id: "example.com".to_string(),
            username: "pj-fry".to_string(),
            user_display_name: "Philip J. Fry".to_string(),
            user_handle: B64Url::try_from("YWxleCBtdWxsZXI").unwrap(),
            key: B64Url::try_from(key).unwrap(),
            fido2_extensions: None,
        }
    }

    fn import_passkey_login(passkey: &PasskeyCredential) -> Login {
        let creation_date = "2024-11-21T09:39:46Z".parse().unwrap();
        let (login, _) = to_login(creation_date, None, Some(passkey), None, None, None);
        login
    }

    #[test]
    fn test_to_login_p256_passkey() {
        let login = import_passkey_login(&passkey_with_key(P256_PKCS8));

        let credentials = login.fido2_credentials.unwrap();
        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0].key_algorithm, "ECDSA");
        assert_eq!(credentials[0].key_curve, "P-256");
        assert_eq!(credentials[0].key_value, P256_PKCS8);
    }

    #[test]
    fn test_to_login_p384_passkey() {
        let login = import_passkey_login(&passkey_with_key(P384_PKCS8));

        let credentials = login.fido2_credentials.unwrap();
        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0].key_algorithm, "ECDSA");
        assert_eq!(credentials[0].key_curve, "P-384");
        assert_eq!(credentials[0].key_value, P384_PKCS8);
    }

    #[test]
    fn test_to_login_p521_passkey() {
        let login = import_passkey_login(&passkey_with_key(P521_PKCS8));

        let credentials = login.fido2_credentials.unwrap();
        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0].key_algorithm, "ECDSA");
        assert_eq!(credentials[0].key_curve, "P-521");
        assert_eq!(credentials[0].key_value, P521_PKCS8);
    }

    /// P-256 PKCS#8 private key with explicit curve parameters instead of the named curve.
    /// WebCrypto accepts it.
    const P256_EXPLICIT_PARAMETERS_PKCS8: &str = "MIIBeQIBADCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP____8AAAABAAAAAAAAAAAAAAAA________________MFsEIP____8AAAABAAAAAAAAAAAAAAAA_______________8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw-J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li_hp_m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP____8AAAAA__________-85vqtpxeehPO5ysL8YyVRAgEBBG0wawIBAQQgG1py-223nCcdmZOvnML8KSkZGVKR2pHIxDHYmatjm_ShRANCAAR-mWyz7YS9MP2SyGxe4PnYOExqEWe_pU_e4NQqtin3zgocFShJOSpizhwBEPW2AUXtH9C1cUfUKds51K0YE5yq";
    /// P-256 PKCS#8 version 0 private key that also carries the `[1] publicKey` field, which only
    /// version 1 allows. Strict DER parsing rejects it, WebCrypto accepts it.
    const P256_V0_WITH_PUBLIC_KEY_PKCS8: &str = "MIHLAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgHNQQrkFBoqpWCsjuFtiRqLuSxHZdDPPQ0CaCVljo4BKhRANCAARvfqmFNLI8bQwRs7D0XI_yHHwCURRKZCAAGtRvj_8qI9_uxUOH1dyDAnQUApjdSvzuw3txBl-wV3WqBrKhF9NQgUIABG9-qYU0sjxtDBGzsPRcj_IcfAJRFEpkIAAa1G-P_yoj3-7FQ4fV3IMCdBQCmN1K_O7De3EGX7BXdaoGsqEX01A";

    #[test]
    fn test_to_login_keeps_unreadable_key_as_p256() {
        // "AAECAwQFBg" is valid base64url but not DER.
        for key in [
            P256_EXPLICIT_PARAMETERS_PKCS8,
            P256_V0_WITH_PUBLIC_KEY_PKCS8,
            "AAECAwQFBg",
        ] {
            let login = import_passkey_login(&passkey_with_key(key));

            let credentials = login.fido2_credentials.unwrap();
            assert_eq!(credentials.len(), 1, "key: {key}");
            assert_eq!(credentials[0].key_algorithm, "ECDSA", "key: {key}");
            assert_eq!(credentials[0].key_curve, "P-256", "key: {key}");
            assert_eq!(credentials[0].key_value, key);
        }
    }

    /// Seed-only ML-DSA PKCS#8 private keys (RFC 9881), from the seed in
    /// draft-ietf-lamps-dilithium-certificates-07 appendix C.
    fn ml_dsa_pkcs8(algorithm: &str) -> String {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let der = match algorithm {
            "ML-DSA-44" => ml_dsa_44::SigningKey::from_seed(&seed).to_pkcs8_der(),
            "ML-DSA-65" => ml_dsa_65::SigningKey::from_seed(&seed).to_pkcs8_der(),
            "ML-DSA-87" => ml_dsa_87::SigningKey::from_seed(&seed).to_pkcs8_der(),
            _ => unreachable!(),
        }
        .unwrap();
        B64Url::from(der.as_slice()).to_string()
    }

    /// PKCS#8 `PrivateKeyInfo` for an `id-ml-dsa-44` key whose private key is a SEQUENCE, as in
    /// the RFC 9881 `both` and `expandedKey` formats, rather than the seed-only `[0]` form.
    const ML_DSA_44_NOT_SEED_ONLY_PKCS8: &[u8] = &[
        0x30, 0x14, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x03, 0x11, 0x04, 0x02, 0x30, 0x00,
    ];

    /// PKCS#8 `PrivateKeyInfo` for an `id-ml-dsa-65` key whose private key is a SEQUENCE, as in
    /// the RFC 9881 `both` and `expandedKey` formats, rather than the seed-only `[0]` form.
    const ML_DSA_65_NOT_SEED_ONLY_PKCS8: &[u8] = &[
        0x30, 0x14, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x03, 0x12, 0x04, 0x02, 0x30, 0x00,
    ];

    /// PKCS#8 `PrivateKeyInfo` for an `id-ml-dsa-87` key whose private key is a SEQUENCE, as in
    /// the RFC 9881 `both` and `expandedKey` formats, rather than the seed-only `[0]` form.
    const ML_DSA_87_NOT_SEED_ONLY_PKCS8: &[u8] = &[
        0x30, 0x14, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x03, 0x13, 0x04, 0x02, 0x30, 0x00,
    ];

    #[test]
    fn test_to_login_ml_dsa_passkeys() {
        for algorithm in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
            let key = ml_dsa_pkcs8(algorithm);
            let login = import_passkey_login(&passkey_with_key(&key));

            let credentials = login.fido2_credentials.unwrap();
            assert_eq!(credentials.len(), 1, "{algorithm}");
            assert_eq!(credentials[0].key_algorithm, algorithm);
            assert_eq!(credentials[0].key_curve, "", "{algorithm}");
            assert_eq!(credentials[0].key_value, key, "{algorithm}");
        }
    }

    #[test]
    fn test_to_login_skips_passkey_with_unsupported_key() {
        let secp256k1 = B64Url::from(SECP256K1_PKCS8).to_string();
        let ml_dsa_44_not_seed_only = B64Url::from(ML_DSA_44_NOT_SEED_ONLY_PKCS8).to_string();
        let ml_dsa_65_not_seed_only = B64Url::from(ML_DSA_65_NOT_SEED_ONLY_PKCS8).to_string();
        let ml_dsa_87_not_seed_only = B64Url::from(ML_DSA_87_NOT_SEED_ONLY_PKCS8).to_string();
        for key in [
            secp256k1.as_str(),
            ED25519_PKCS8,
            ml_dsa_44_not_seed_only.as_str(),
            ml_dsa_65_not_seed_only.as_str(),
            ml_dsa_87_not_seed_only.as_str(),
        ] {
            let login = import_passkey_login(&passkey_with_key(key));

            assert!(login.fido2_credentials.is_none(), "key: {key}");
            // The login itself is still imported from the passkey's metadata.
            assert_eq!(login.username, Some("pj-fry".to_string()));
            assert_eq!(
                login.login_uris[0].uri,
                Some("https://example.com".to_string())
            );
        }
    }

    #[test]
    fn test_passkey_algorithm_errors() {
        let decode = |key: &str| Vec::<u8>::from(B64Url::try_from(key).unwrap());

        assert!(matches!(
            passkey_algorithm(SECP256K1_PKCS8),
            Err(UnsupportedPasskeyKeyError::Curve(oid)) if oid.to_string() == "1.3.132.0.10"
        ));
        assert!(matches!(
            passkey_algorithm(&decode(ED25519_PKCS8)),
            Err(UnsupportedPasskeyKeyError::Algorithm(oid)) if oid.to_string() == "1.3.101.112"
        ));
        assert!(matches!(
            passkey_algorithm(ML_DSA_44_NOT_SEED_ONLY_PKCS8),
            Err(UnsupportedPasskeyKeyError::MlDsaKeyFormat)
        ));
    }

    #[test]
    fn test_passkey_algorithm_without_named_curve_is_p256() {
        // PrivateKeyInfo { version 0, AlgorithmIdentifier { id-ecPublicKey }, OCTET STRING }
        // with the EC parameters absent.
        let absent_parameters: &[u8] = &[
            0x30, 0x12, 0x02, 0x01, 0x00, 0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
            0x02, 0x01, 0x04, 0x02, 0x30, 0x00,
        ];
        // The same key with NULL EC parameters (`implicitCurve`).
        let null_parameters: &[u8] = &[
            0x30, 0x14, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
            0x02, 0x01, 0x05, 0x00, 0x04, 0x02, 0x30, 0x00,
        ];

        assert_eq!(
            passkey_algorithm(absent_parameters).unwrap(),
            PasskeyAlgorithm::Ecdsa(Curve::P256)
        );
        assert_eq!(
            passkey_algorithm(null_parameters).unwrap(),
            PasskeyAlgorithm::Ecdsa(Curve::P256)
        );
    }

    #[test]
    fn test_to_uris_with_urls_only() {
        let scope = CredentialScope {
            urls: vec![
                "https://vault.bitwarden.com".to_string(),
                "https://bitwarden.com".to_string(),
            ],
            android_apps: vec![],
        };

        let uris = to_uris(&scope);

        assert_eq!(
            uris,
            vec![
                LoginUri {
                    uri: Some("https://vault.bitwarden.com".to_string()),
                    r#match: None
                },
                LoginUri {
                    uri: Some("https://bitwarden.com".to_string()),
                    r#match: None
                },
            ]
        );
    }

    #[test]
    fn test_to_uris_with_android_apps_only() {
        let scope = CredentialScope {
            urls: vec![],
            android_apps: vec![
                credential_exchange_format::AndroidAppIdCredential {
                    bundle_id: "com.bitwarden.app".to_string(),
                    certificate: None,
                    name: None,
                },
                credential_exchange_format::AndroidAppIdCredential {
                    bundle_id: "com.example.app".to_string(),
                    certificate: None,
                    name: None,
                },
            ],
        };

        let uris = to_uris(&scope);

        assert_eq!(
            uris,
            vec![
                LoginUri {
                    uri: Some("androidapp://com.bitwarden.app".to_string()),
                    r#match: None
                },
                LoginUri {
                    uri: Some("androidapp://com.example.app".to_string()),
                    r#match: None
                },
            ]
        );
    }

    #[test]
    fn test_to_uris_with_mixed_urls_and_android_apps() {
        let scope = CredentialScope {
            urls: vec![
                "https://vault.bitwarden.com".to_string(),
                "https://bitwarden.com".to_string(),
            ],
            android_apps: vec![
                credential_exchange_format::AndroidAppIdCredential {
                    bundle_id: "com.bitwarden.app".to_string(),
                    certificate: None,
                    name: None,
                },
                credential_exchange_format::AndroidAppIdCredential {
                    bundle_id: "com.example.app".to_string(),
                    certificate: None,
                    name: None,
                },
            ],
        };

        let uris = to_uris(&scope);

        assert_eq!(
            uris,
            vec![
                LoginUri {
                    uri: Some("https://vault.bitwarden.com".to_string()),
                    r#match: None
                },
                LoginUri {
                    uri: Some("https://bitwarden.com".to_string()),
                    r#match: None
                },
                LoginUri {
                    uri: Some("androidapp://com.bitwarden.app".to_string()),
                    r#match: None
                },
                LoginUri {
                    uri: Some("androidapp://com.example.app".to_string()),
                    r#match: None
                },
            ]
        );
    }

    #[test]
    fn test_to_uris_with_empty_scope() {
        let scope = CredentialScope {
            urls: vec![],
            android_apps: vec![],
        };

        let uris = to_uris(&scope);

        assert!(uris.is_empty());
    }

    #[test]
    fn test_credential_scope_with_android_apps_only() {
        let login = Login {
            username: None,
            password: None,
            login_uris: vec![
                LoginUri {
                    uri: Some("androidapp://com.bitwarden.app".to_string()),
                    r#match: None,
                },
                LoginUri {
                    uri: Some("androidapp://com.example.app".to_string()),
                    r#match: None,
                },
            ],
            totp: None,
            fido2_credentials: None,
        };

        let scope: CredentialScope = login.into();
        assert!(scope.urls.is_empty());
        assert_eq!(scope.android_apps.len(), 2);
        assert_eq!(scope.android_apps[0].bundle_id, "com.bitwarden.app");
        assert_eq!(scope.android_apps[1].bundle_id, "com.example.app");
    }

    #[test]
    fn test_credential_scope_with_mixed_urls_and_android_apps() {
        let login = Login {
            username: None,
            password: None,
            login_uris: vec![
                LoginUri {
                    uri: Some("https://vault.bitwarden.com".to_string()),
                    r#match: None,
                },
                LoginUri {
                    uri: Some("androidapp://com.bitwarden.app".to_string()),
                    r#match: None,
                },
                LoginUri {
                    uri: Some("https://bitwarden.com".to_string()),
                    r#match: None,
                },
                LoginUri {
                    uri: Some("androidapp://com.example.app".to_string()),
                    r#match: None,
                },
            ],
            totp: None,
            fido2_credentials: None,
        };

        let scope: CredentialScope = login.into();
        assert_eq!(
            scope.urls,
            vec![
                "https://vault.bitwarden.com".to_string(),
                "https://bitwarden.com".to_string(),
            ]
        );
        assert_eq!(scope.android_apps.len(), 2);
        assert_eq!(scope.android_apps[0].bundle_id, "com.bitwarden.app");
        assert_eq!(scope.android_apps[1].bundle_id, "com.example.app");
    }

    #[test]
    fn test_to_fields() {
        let scope = CredentialScope {
            urls: vec![
                "https://vault.bitwarden.com".to_string(),
                "https://bitwarden.com".to_string(),
            ],
            android_apps: vec![
                credential_exchange_format::AndroidAppIdCredential {
                    bundle_id: "com.bitwarden.app".to_string(),
                    certificate: None,
                    name: None,
                },
                credential_exchange_format::AndroidAppIdCredential {
                    bundle_id: "com.example.app".to_string(),
                    certificate: None,
                    name: None,
                },
            ],
        };

        let fields = to_fields(&scope);
        assert_eq!(
            fields,
            vec![
                Field {
                    name: Some("Url 1".to_string()),
                    value: Some("https://vault.bitwarden.com".to_string()),
                    r#type: FieldType::Text as u8,
                    linked_id: None,
                },
                Field {
                    name: Some("Url 2".to_string()),
                    value: Some("https://bitwarden.com".to_string()),
                    r#type: FieldType::Text as u8,
                    linked_id: None,
                },
                Field {
                    name: Some("Android App 1".to_string()),
                    value: Some("com.bitwarden.app".to_string()),
                    r#type: FieldType::Text as u8,
                    linked_id: None,
                },
                Field {
                    name: Some("Android App 2".to_string()),
                    value: Some("com.example.app".to_string()),
                    r#type: FieldType::Text as u8,
                    linked_id: None,
                },
            ]
        );
    }

    // TOTP tests
    #[test]
    fn test_totp_credential_to_totp_basic() {
        let totp = TotpCredential {
            secret: "Hello World!".as_bytes().to_vec().into(),
            period: 30,
            digits: 6,
            username: Some("test@example.com".to_string()),
            algorithm: OTPHashAlgorithm::Sha1,
            issuer: Some("Example".to_string()),
        };

        let bitwarden_totp = totp_credential_to_totp(&totp);
        let otpauth = bitwarden_totp.to_string();

        assert!(otpauth.starts_with("otpauth://totp/Example:test%40example%2Ecom?secret="));
        assert!(otpauth.contains("&issuer=Example"));
        // Default period (30) and digits (6) and algorithm (SHA1) should not be included
        assert!(!otpauth.contains("&period=30"));
        assert!(!otpauth.contains("&digits=6"));
        assert!(!otpauth.contains("&algorithm=SHA1"));
    }

    #[test]
    fn test_totp_credential_to_totp_custom_parameters() {
        let totp = TotpCredential {
            secret: "Hello World!".as_bytes().to_vec().into(),
            period: 60,
            digits: 8,
            username: Some("user".to_string()),
            algorithm: OTPHashAlgorithm::Sha256,
            issuer: Some("Custom Issuer".to_string()),
        };

        let bitwarden_totp = totp_credential_to_totp(&totp);
        let otpauth = bitwarden_totp.to_string();

        assert!(otpauth.contains("Custom%20Issuer:user"));
        assert!(otpauth.contains("&issuer=Custom%20Issuer"));
        assert!(otpauth.contains("&period=60"));
        assert!(otpauth.contains("&digits=8"));
        assert!(otpauth.contains("&algorithm=SHA256"));
    }

    // Algorithm conversion tests
    #[test]
    fn test_convert_otp_algorithm_sha1() {
        let result = convert_otp_algorithm(&OTPHashAlgorithm::Sha1);
        assert_eq!(result, TotpAlgorithm::Sha1);
    }

    #[test]
    fn test_convert_otp_algorithm_sha256() {
        let result = convert_otp_algorithm(&OTPHashAlgorithm::Sha256);
        assert_eq!(result, TotpAlgorithm::Sha256);
    }

    #[test]
    fn test_convert_otp_algorithm_sha512() {
        let result = convert_otp_algorithm(&OTPHashAlgorithm::Sha512);
        assert_eq!(result, TotpAlgorithm::Sha512);
    }

    #[test]
    fn test_convert_otp_algorithm_steam() {
        let result = convert_otp_algorithm(&OTPHashAlgorithm::Unknown("steam".to_string()));
        assert_eq!(result, TotpAlgorithm::Steam);
    }

    #[test]
    fn test_convert_otp_algorithm_steam_case_sensitive() {
        // Test that "steam" is case-sensitive
        let result = convert_otp_algorithm(&OTPHashAlgorithm::Unknown("Steam".to_string()));
        assert_eq!(result, TotpAlgorithm::Sha1); // will default to SHA1
    }

    #[test]
    fn test_convert_otp_algorithm_unknown_empty() {
        let result = convert_otp_algorithm(&OTPHashAlgorithm::Unknown("".to_string()));
        assert_eq!(result, TotpAlgorithm::Sha1); // will default to SHA1
    }

    #[test]
    fn test_convert_otp_algorithm_unknown_md5() {
        // Test an algorithm that might exist in other systems but isn't supported
        let result = convert_otp_algorithm(&OTPHashAlgorithm::Unknown("md5".to_string()));
        assert_eq!(result, TotpAlgorithm::Sha1); // will default to SHA1
    }

    #[test]
    fn test_convert_otp_algorithm_unknown_whitespace() {
        // Test steam with whitespace (will not match)
        let result = convert_otp_algorithm(&OTPHashAlgorithm::Unknown(" steam ".to_string()));
        assert_eq!(result, TotpAlgorithm::Sha1); // will default to SHA1
    }

    // Tests for the new helper functions
    #[test]
    fn test_passkey_rp_id_to_uri_with_domain() {
        let uri = passkey_rp_id_to_uri("example.com");
        assert_eq!(uri.uri, Some("https://example.com".to_string()));
        assert_eq!(uri.r#match, None);
    }

    #[test]
    fn test_passkey_rp_id_to_uri_with_https() {
        let uri = passkey_rp_id_to_uri("https://example.com");
        assert_eq!(uri.uri, Some("https://example.com".to_string()));
        assert_eq!(uri.r#match, None);
    }

    #[test]
    fn test_passkey_rp_id_to_uri_without_domain() {
        let uri = passkey_rp_id_to_uri("localhost");
        assert_eq!(uri.uri, Some("localhost".to_string()));
        assert_eq!(uri.r#match, None);
    }

    #[test]
    fn test_create_login_uri() {
        let uri = create_login_uri("https://test.example".to_string());
        assert_eq!(uri.uri, Some("https://test.example".to_string()));
        assert_eq!(uri.r#match, None);
    }
}
