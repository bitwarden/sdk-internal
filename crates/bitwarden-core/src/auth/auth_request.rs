use bitwarden_api_api::models::{
    AuthRequestCreateRequestModel, AuthRequestType as ApiAuthRequestType,
};
use bitwarden_crypto::{
    CryptoError, PrivateKey, PublicKey, PublicKeyEncryptionAlgorithm, SpkiPublicKeyBytes,
    UnsignedSharedKey, fingerprint, generate_random_alphanumeric,
};
#[cfg(feature = "internal")]
use bitwarden_crypto::{EncString, SymmetricCryptoKey};
use bitwarden_encoding::B64;
use bitwarden_error::bitwarden_error;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(feature = "internal")]
use crate::client::encryption_settings::EncryptionSettingsError;
use crate::{
    ApiError, AuthRequestId, Client, MissingFieldError, key_management::SymmetricKeySlotId, require,
};

/// The fingerprint phrase of an auth request's public key, derived with the requesting user's
/// email.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct AuthRequestFingerprint {
    /// The auth request the fingerprint belongs to.
    pub auth_request_id: AuthRequestId,
    /// Five words from the EFF long word list, joined with `-`.
    pub fingerprint_text: String,
}

impl AuthRequestFingerprint {
    /// Derives the fingerprint of `public_key` for `email`.
    pub fn derive(
        auth_request_id: AuthRequestId,
        email: &str,
        public_key: &PublicKey,
    ) -> Result<Self, CryptoError> {
        // The requesting and the approving device must derive from the same material.
        let email = email.to_lowercase();

        Ok(Self {
            auth_request_id,
            fingerprint_text: fingerprint(&email, &public_key.to_der()?)?,
        })
    }
}

/// The kind of auth request to create.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[bitwarden_ffi::wasm_record]
pub enum AuthRequestType {
    /// Log in and unlock on this device with another device's approval. Posted anonymously.
    AuthenticateAndUnlock,
    /// Unlock on this device with an organization admin's approval. Posted with the access token
    /// of the signed-in user.
    AdminApproval,
}

/// Response for `new_auth_request`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct AuthRequestResponse {
    /// Base64 encoded private key
    /// This key is temporarily passed back and will most likely not be available in the future
    pub private_key: B64,
    /// Fingerprint of the public key
    pub fingerprint: AuthRequestFingerprint,
    /// Access code
    pub access_code: String,
}

/// Errors that can occur when creating or reading an auth request.
#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum AuthRequestError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The server returned a public key that does not parse.
    #[error("The auth request public key is invalid")]
    InvalidPublicKey,
}

/// The key pair and access code of a new auth request, before it is posted.
pub(crate) struct AuthRequestKeys {
    pub(crate) private_key: PrivateKey,
    pub(crate) public_key: PublicKey,
    pub(crate) access_code: String,
}

/// Generates the key pair and access code of a new auth request.
pub(crate) fn make_auth_request_keys() -> AuthRequestKeys {
    let private_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1);

    AuthRequestKeys {
        public_key: private_key.to_public_key(),
        private_key,
        access_code: generate_random_alphanumeric(25),
    }
}

/// Initiate a new auth request.
///
/// Generates a private key and access code, and posts the public key to the server, which
/// transmits it to another device. The user confirms the fingerprint there, and the user key is
/// then encapsulated to the public key and returned to this device.
pub(crate) async fn new_auth_request(
    client: &Client,
    email: &str,
    device_identifier: String,
    request_type: AuthRequestType,
) -> Result<AuthRequestResponse, AuthRequestError> {
    let keys = make_auth_request_keys();
    let response = post_auth_request(client, email, device_identifier, request_type, &keys).await?;
    let auth_request_id = AuthRequestId::new(require!(response.id));

    Ok(AuthRequestResponse {
        private_key: keys.private_key.to_der()?.as_ref().into(),
        fingerprint: AuthRequestFingerprint::derive(auth_request_id, email, &keys.public_key)?,
        access_code: keys.access_code,
    })
}

/// Posts an auth request with the given keys.
pub(crate) async fn post_auth_request(
    client: &Client,
    email: &str,
    device_identifier: String,
    request_type: AuthRequestType,
    keys: &AuthRequestKeys,
) -> Result<bitwarden_api_api::models::AuthRequestResponseModel, AuthRequestError> {
    let config = client.internal.get_api_configurations();
    let api = config.api_client.auth_requests_api();

    let request = AuthRequestCreateRequestModel {
        email: email.to_owned(),
        public_key: B64::from(keys.public_key.to_der()?.as_ref()).to_string(),
        device_identifier,
        access_code: keys.access_code.clone(),
        r#type: match request_type {
            AuthRequestType::AuthenticateAndUnlock => ApiAuthRequestType::AuthenticateAndUnlock,
            AuthRequestType::AdminApproval => ApiAuthRequestType::AdminApproval,
        },
    };

    // The server only accepts admin approval requests on the authenticated endpoint.
    let response = match request_type {
        AuthRequestType::AuthenticateAndUnlock => api.post(Some(request)).await,
        AuthRequestType::AdminApproval => api.post_admin_request(Some(request)).await,
    };

    Ok(response?)
}

/// Fetches an auth request and returns the fingerprint of its public key for `email`.
pub(crate) async fn auth_request_fingerprint(
    client: &Client,
    auth_request_id: AuthRequestId,
    email: &str,
) -> Result<AuthRequestFingerprint, AuthRequestError> {
    let public_key = fetch_auth_request_key(client, auth_request_id).await?;

    Ok(AuthRequestFingerprint::derive(
        auth_request_id,
        email,
        &public_key,
    )?)
}

/// Fetches an auth request's public key from the server.
async fn fetch_auth_request_key(
    client: &Client,
    auth_request_id: AuthRequestId,
) -> Result<PublicKey, AuthRequestError> {
    let response = client
        .internal
        .get_api_configurations()
        .api_client
        .auth_requests_api()
        .get(auth_request_id.into())
        .await?;

    let der = require!(response.public_key)
        .parse::<B64>()
        .map_err(|_| AuthRequestError::InvalidPublicKey)?;

    PublicKey::from_der(&SpkiPublicKeyBytes::from(&der))
        .map_err(|_| AuthRequestError::InvalidPublicKey)
}

/// Decrypt the user key using the private key generated previously.
#[cfg(feature = "internal")]
pub(crate) fn auth_request_decrypt_user_key(
    private_key: B64,
    user_key: UnsignedSharedKey,
) -> Result<SymmetricCryptoKey, EncryptionSettingsError> {
    let key = PrivateKey::from_der(&private_key.as_bytes().into())?;
    #[expect(deprecated)]
    let key: SymmetricCryptoKey = user_key.decapsulate_key_unsigned(&key)?;
    Ok(key)
}

/// Decrypt the user key using the private key generated previously.
#[cfg(feature = "internal")]
pub(crate) fn auth_request_decrypt_master_key(
    private_key: B64,
    master_key: UnsignedSharedKey,
    user_key: EncString,
) -> Result<SymmetricCryptoKey, EncryptionSettingsError> {
    use bitwarden_crypto::MasterKey;

    let key = PrivateKey::from_der(&private_key.as_bytes().into())?;
    #[expect(deprecated)]
    let master_key: SymmetricCryptoKey = master_key.decapsulate_key_unsigned(&key)?;
    let master_key = MasterKey::try_from(&master_key)?;

    Ok(master_key.decrypt_user_key(user_key)?)
}

#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum ApproveAuthRequestError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    AuthRequest(#[from] AuthRequestError),
    /// The auth request's public key does not match the confirmed fingerprint.
    #[error("The auth request public key does not match the fingerprint")]
    UntrustedPublicKey,
}

/// Approve an auth request.
///
/// Fetches the auth request's public key, checks it against the fingerprint the user confirmed,
/// and encapsulates the user key to it.
pub(crate) async fn approve_auth_request(
    client: &Client,
    fingerprint: AuthRequestFingerprint,
    email: &str,
) -> Result<UnsignedSharedKey, ApproveAuthRequestError> {
    let public_key = fetch_auth_request_key(client, fingerprint.auth_request_id).await?;

    let derived = AuthRequestFingerprint::derive(fingerprint.auth_request_id, email, &public_key)?;
    if derived != fingerprint {
        return Err(ApproveAuthRequestError::UntrustedPublicKey);
    }

    encapsulate_user_key(client, &public_key)
}

/// Encapsulates the user key to `public_key`.
fn encapsulate_user_key(
    client: &Client,
    public_key: &PublicKey,
) -> Result<UnsignedSharedKey, ApproveAuthRequestError> {
    let key_store = client.internal.get_key_store();
    let ctx = key_store.context();

    // FIXME: [PM-18110] This should be removed once the key store can handle public key encryption
    #[allow(deprecated)]
    let key = ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)?;

    #[expect(deprecated)]
    Ok(UnsignedSharedKey::encapsulate_key_unsigned(
        key, public_key,
    )?)
}

#[cfg(test)]
mod tests {
    use std::{
        num::NonZeroU32,
        sync::{Arc, Mutex},
    };

    use bitwarden_api_api::{apis::ApiClient, models::AuthRequestResponseModel};
    use bitwarden_crypto::{BitwardenLegacyKeyBytes, Kdf};

    use super::*;
    use crate::{
        UserId,
        client::ApiConfigurations,
        key_management::{
            MasterPasswordUnlockData, SymmetricKeySlotId,
            account_cryptographic_state::WrappedAccountCryptographicState,
            crypto::{AuthRequestMethod, InitUserCryptoMethod, InitUserCryptoRequest},
        },
    };

    #[test]
    fn test_auth_request() {
        let keys = make_auth_request_keys();
        let private_key: B64 = keys.private_key.to_der().unwrap().as_ref().into();

        let secret = vec![
            111, 32, 97, 169, 4, 241, 174, 74, 239, 206, 113, 86, 174, 68, 216, 238, 52, 85, 156,
            27, 134, 149, 54, 55, 91, 147, 45, 130, 131, 237, 51, 31, 191, 106, 155, 14, 160, 82,
            47, 40, 96, 31, 114, 127, 212, 187, 167, 110, 205, 116, 198, 243, 218, 72, 137, 53,
            248, 43, 255, 67, 35, 61, 245, 93,
        ];

        let secret = BitwardenLegacyKeyBytes::from(secret);
        #[expect(deprecated)]
        let encrypted = UnsignedSharedKey::encapsulate_key_unsigned(
            &SymmetricCryptoKey::try_from(&secret).unwrap(),
            &keys.public_key,
        )
        .unwrap();

        let decrypted = auth_request_decrypt_user_key(private_key, encrypted).unwrap();

        assert_eq!(decrypted.to_encoded().to_vec(), secret.to_vec());
    }

    const APPROVER_USER_KEY: &str = "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=";
    const APPROVER_PRIVATE_KEY: &str = "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4=";
    /// Public key of a pending auth request, and its fingerprint for [`APPROVER_EMAIL`].
    const AUTH_REQUEST_PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvyLRDUwXB4BfQ507D4meFPmwn5zwy3IqTPJO4plrrhnclWahXa240BzyFW9gHgYu+Jrgms5xBfRTBMcEsqqNm7+JpB6C1B6yvnik0DpJgWQw1rwvy4SUYidpR/AWbQi47n/hvnmzI/sQxGddVfvWu1iTKOlf5blbKYAXnUE5DZBGnrWfacNXwRRdtP06tFB0LwDgw+91CeLSJ9py6dm1qX5JIxoO8StJOQl65goLCdrTWlox+0Jh4xFUfCkb+s3px+OhSCzJbvG/hlrSRcUz5GnwlCEyF3v5lfUtV96MJD+78d8pmH6CfFAp2wxKRAbGdk+JccJYO6y6oIXd3Fm7twIDAQAB";
    const AUTH_REQUEST_FINGERPRINT: &str = "childless-unfair-prowler-dropbox-designate";
    const APPROVER_EMAIL: &str = "test@bitwarden.com";
    const AUTH_REQUEST_ID: &str = "4a3b7f6e-1c2d-4e5f-8a9b-0c1d2e3f4a5b";

    /// An unlocked client whose API serves `public_key` as the key of the test auth request.
    fn approver(public_key: &'static str) -> Client {
        let client = Client::builder()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(move |mock| {
                    mock.auth_requests_api.expect_get().returning(move |id| {
                        Ok(AuthRequestResponseModel {
                            id: Some(id),
                            public_key: Some(public_key.to_owned()),
                            ..Default::default()
                        })
                    });
                }),
            )))
            .build();

        client
            .internal
            .initialize_user_crypto_master_password_unlock(
                "asdfasdfasdf".to_string(),
                MasterPasswordUnlockData {
                    kdf: Kdf::PBKDF2 {
                        iterations: NonZeroU32::new(600_000).unwrap(),
                    },
                    master_key_wrapped_user_key: APPROVER_USER_KEY.parse().unwrap(),
                    salt: APPROVER_EMAIL.to_string(),
                    contained_key_id: None,
                },
                WrappedAccountCryptographicState::V1 {
                    private_key: APPROVER_PRIVATE_KEY.parse().unwrap(),
                },
                &None,
            )
            .unwrap();

        client
    }

    fn auth_request_id() -> AuthRequestId {
        AUTH_REQUEST_ID.parse().unwrap()
    }

    #[tokio::test]
    async fn test_auth_request_fingerprint() {
        let client = approver(AUTH_REQUEST_PUBLIC_KEY);

        // The requesting device may have used another casing of the same email.
        let fingerprint =
            auth_request_fingerprint(&client, auth_request_id(), "Test@Bitwarden.com")
                .await
                .unwrap();

        assert_eq!(
            fingerprint,
            AuthRequestFingerprint {
                auth_request_id: auth_request_id(),
                fingerprint_text: AUTH_REQUEST_FINGERPRINT.to_string(),
            }
        );
    }

    #[tokio::test]
    async fn test_approve() {
        let client = approver(AUTH_REQUEST_PUBLIC_KEY);
        let fingerprint = AuthRequestFingerprint {
            auth_request_id: auth_request_id(),
            fingerprint_text: AUTH_REQUEST_FINGERPRINT.to_string(),
        };

        approve_auth_request(&client, fingerprint, APPROVER_EMAIL)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_approve_refuses_a_swapped_key() {
        let swapped: &'static str = Box::leak(
            B64::from(
                make_auth_request_keys()
                    .public_key
                    .to_der()
                    .unwrap()
                    .as_ref(),
            )
            .to_string()
            .into_boxed_str(),
        );
        let client = approver(swapped);
        let fingerprint = AuthRequestFingerprint {
            auth_request_id: auth_request_id(),
            fingerprint_text: AUTH_REQUEST_FINGERPRINT.to_string(),
        };

        let result = approve_auth_request(&client, fingerprint, APPROVER_EMAIL).await;

        assert!(matches!(
            result,
            Err(ApproveAuthRequestError::UntrustedPublicKey)
        ));
    }

    #[tokio::test]
    async fn test_new_auth_request_posts_admin_approval_to_the_admin_endpoint() {
        let posted = Arc::new(Mutex::new(None));
        let captured = posted.clone();
        let client = Client::builder()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(move |mock| {
                    mock.auth_requests_api.expect_post().never();
                    mock.auth_requests_api
                        .expect_post_admin_request()
                        .once()
                        .returning(move |request| {
                            *captured.lock().unwrap() = request;
                            Ok(AuthRequestResponseModel {
                                id: Some(AUTH_REQUEST_ID.parse().unwrap()),
                                ..Default::default()
                            })
                        });
                }),
            )))
            .build();

        let response = new_auth_request(
            &client,
            APPROVER_EMAIL,
            "device".to_string(),
            AuthRequestType::AdminApproval,
        )
        .await
        .unwrap();

        let posted = posted.lock().unwrap().take().unwrap();
        assert_eq!(posted.r#type, ApiAuthRequestType::AdminApproval);
        assert_eq!(posted.access_code, response.access_code);

        // The fingerprint is the one the approver derives from the posted key.
        let public_key = PublicKey::from_der(&SpkiPublicKeyBytes::from(
            &posted.public_key.parse::<B64>().unwrap(),
        ))
        .unwrap();
        assert_eq!(
            response.fingerprint,
            AuthRequestFingerprint::derive(auth_request_id(), APPROVER_EMAIL, &public_key).unwrap()
        );
    }

    #[tokio::test]
    async fn test_new_auth_request_posts_login_anonymously() {
        let client = Client::builder()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(|mock| {
                    mock.auth_requests_api.expect_post_admin_request().never();
                    mock.auth_requests_api
                        .expect_post()
                        .once()
                        .withf(|request| {
                            request.as_ref().unwrap().r#type
                                == ApiAuthRequestType::AuthenticateAndUnlock
                        })
                        .returning(|_| {
                            Ok(AuthRequestResponseModel {
                                id: Some(AUTH_REQUEST_ID.parse().unwrap()),
                                ..Default::default()
                            })
                        });
                }),
            )))
            .build();

        let response = new_auth_request(
            &client,
            APPROVER_EMAIL,
            "device".to_string(),
            AuthRequestType::AuthenticateAndUnlock,
        )
        .await
        .unwrap();

        assert_eq!(response.fingerprint.auth_request_id, auth_request_id());
    }

    #[tokio::test]
    async fn test_decrypt_user_key() {
        let private_key = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCzLtEUdxfcLxDj84yaGFsVF5hZ8Hjlb08NMQDy1RnBma06I3ZESshLYzVz4r/gegMn9OOltfV/Yxlyvida8oW6qdlfJ7AVz6Oa8pV7BiL40C7b76+oqraQpyYw2HChANB1AhXL9SqWngKmLZwjA7qiCrmcc0kZHeOb4KnKtp9iVvPVs+8veFvKgYO4ba2AAOHKFdR0W55/agXfAy+fWUAkC8mc9ikyJdQWaPV6OZvC2XFkOseBQm9Rynudh3BQpoWiL6w620efe7t5k+02/EyOFJL9f/XEEjM/+Yo0t3LAfkuhHGeKiRST59Xc9hTEmyJTeVXROtz+0fjqOp3xkaObAgMBAAECggEACs4xhnO0HaZhh1/iH7zORMIRXKeyxP2LQiTR8xwN5JJ9wRWmGAR9VasS7EZFTDidIGVME2u/h4s5EqXnhxfO+0gGksVvgNXJ/qw87E8K2216g6ZNo6vSGA7H1GH2voWwejJ4/k/cJug6dz2S402rRAKh2Wong1arYHSkVlQp3diiMa5FHAOSE+Cy09O2ZsaF9IXQYUtlW6AVXFrBEPYH2kvkaPXchh8VETMijo6tbvoKLnUHe+wTaDMls7hy8exjtVyI59r3DNzjy1lNGaGb5QSnFMXR+eHhPZc844Wv02MxC15zKABADrl58gpJyjTl6XpDdHCYGsmGpVGH3X9TQQKBgQDz/9beFjzq59ve6rGwn+EtnQfSsyYT+jr7GN8lNEXb3YOFXBgPhfFIcHRh2R00Vm9w2ApfAx2cd8xm2I6HuvQ1Os7g26LWazvuWY0Qzb+KaCLQTEGH1RnTq6CCG+BTRq/a3J8M4t38GV5TWlzv8wr9U4dl6FR4efjb65HXs1GQ4QKBgQC7/uHfrOTEHrLeIeqEuSl0vWNqEotFKdKLV6xpOvNuxDGbgW4/r/zaxDqt0YBOXmRbQYSEhmO3oy9J6XfE1SUln0gbavZeW0HESCAmUIC88bDnspUwS9RxauqT5aF8ODKN/bNCWCnBM1xyonPOs1oT1nyparJVdQoG//Y7vkB3+wKBgBqLqPq8fKAp3XfhHLfUjREDVoiLyQa/YI9U42IOz9LdxKNLo6p8rgVthpvmnRDGnpUuS+KOWjhdqDVANjF6G3t3DG7WNl8Rh5Gk2H4NhFswfSkgQrjebFLlBy9gjQVCWXt8KSmjvPbiY6q52Aaa8IUjA0YJAregvXxfopxO+/7BAoGARicvEtDp7WWnSc1OPoj6N14VIxgYcI7SyrzE0d/1x3ffKzB5e7qomNpxKzvqrVP8DzG7ydh8jaKPmv1MfF8tpYRy3AhmN3/GYwCnPqT75YYrhcrWcVdax5gmQVqHkFtIQkRSCIftzPLlpMGKha/YBV8c1fvC4LD0NPh/Ynv0gtECgYEAyOZg95/kte0jpgUEgwuMrzkhY/AaUJULFuR5MkyvReEbtSBQwV5tx60+T95PHNiFooWWVXiLMsAgyI2IbkxVR1Pzdri3gWK5CTfqb7kLuaj/B7SGvBa2Sxo478KS5K8tBBBWkITqo+wLC0mn3uZi1dyMWO1zopTA+KtEGF2dtGQ=".parse()
        .unwrap();

        let enc_user_key = "4.dxbd5OMwi/Avy7DQxvLV+Z7kDJgHBtg/jAbgYNO7QU0Zii4rLFNco2lS5aS9z42LTZHc2p5HYwn2ZwkZNfHsQ6//d5q40MDgGYJMKBXOZP62ZHhct1XsvYBmtcUtIOm5j2HSjt2pjEuGAc1LbyGIWRJJQ3Lp1ULbL2m71I+P23GF36JyOM8SUWvpvxE/3+qqVhRFPG2VqMCYa2kLLxwVfUmpV+KKjX1TXsrq6pfJIwHNwHw4h7MSfD8xTy2bx4MiBt638Z9Vt1pGsSQkh9RgPvCbnhuCpZQloUgJ8ByLVEcrlKx3yaaxiQXvte+ZhuOI7rGdjmoVoOzisooje4JgYw==".parse().unwrap();
        let dec = auth_request_decrypt_user_key(private_key, enc_user_key).unwrap();

        assert_eq!(
            &dec.to_encoded().to_vec(),
            &[
                201, 37, 234, 213, 21, 75, 40, 70, 149, 213, 234, 16, 19, 251, 162, 245, 161, 74,
                34, 245, 211, 151, 211, 192, 95, 10, 117, 50, 88, 223, 23, 157
            ]
        );
    }

    #[tokio::test]
    async fn test_decrypt_master_key() {
        let private_key = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCzLtEUdxfcLxDj84yaGFsVF5hZ8Hjlb08NMQDy1RnBma06I3ZESshLYzVz4r/gegMn9OOltfV/Yxlyvida8oW6qdlfJ7AVz6Oa8pV7BiL40C7b76+oqraQpyYw2HChANB1AhXL9SqWngKmLZwjA7qiCrmcc0kZHeOb4KnKtp9iVvPVs+8veFvKgYO4ba2AAOHKFdR0W55/agXfAy+fWUAkC8mc9ikyJdQWaPV6OZvC2XFkOseBQm9Rynudh3BQpoWiL6w620efe7t5k+02/EyOFJL9f/XEEjM/+Yo0t3LAfkuhHGeKiRST59Xc9hTEmyJTeVXROtz+0fjqOp3xkaObAgMBAAECggEACs4xhnO0HaZhh1/iH7zORMIRXKeyxP2LQiTR8xwN5JJ9wRWmGAR9VasS7EZFTDidIGVME2u/h4s5EqXnhxfO+0gGksVvgNXJ/qw87E8K2216g6ZNo6vSGA7H1GH2voWwejJ4/k/cJug6dz2S402rRAKh2Wong1arYHSkVlQp3diiMa5FHAOSE+Cy09O2ZsaF9IXQYUtlW6AVXFrBEPYH2kvkaPXchh8VETMijo6tbvoKLnUHe+wTaDMls7hy8exjtVyI59r3DNzjy1lNGaGb5QSnFMXR+eHhPZc844Wv02MxC15zKABADrl58gpJyjTl6XpDdHCYGsmGpVGH3X9TQQKBgQDz/9beFjzq59ve6rGwn+EtnQfSsyYT+jr7GN8lNEXb3YOFXBgPhfFIcHRh2R00Vm9w2ApfAx2cd8xm2I6HuvQ1Os7g26LWazvuWY0Qzb+KaCLQTEGH1RnTq6CCG+BTRq/a3J8M4t38GV5TWlzv8wr9U4dl6FR4efjb65HXs1GQ4QKBgQC7/uHfrOTEHrLeIeqEuSl0vWNqEotFKdKLV6xpOvNuxDGbgW4/r/zaxDqt0YBOXmRbQYSEhmO3oy9J6XfE1SUln0gbavZeW0HESCAmUIC88bDnspUwS9RxauqT5aF8ODKN/bNCWCnBM1xyonPOs1oT1nyparJVdQoG//Y7vkB3+wKBgBqLqPq8fKAp3XfhHLfUjREDVoiLyQa/YI9U42IOz9LdxKNLo6p8rgVthpvmnRDGnpUuS+KOWjhdqDVANjF6G3t3DG7WNl8Rh5Gk2H4NhFswfSkgQrjebFLlBy9gjQVCWXt8KSmjvPbiY6q52Aaa8IUjA0YJAregvXxfopxO+/7BAoGARicvEtDp7WWnSc1OPoj6N14VIxgYcI7SyrzE0d/1x3ffKzB5e7qomNpxKzvqrVP8DzG7ydh8jaKPmv1MfF8tpYRy3AhmN3/GYwCnPqT75YYrhcrWcVdax5gmQVqHkFtIQkRSCIftzPLlpMGKha/YBV8c1fvC4LD0NPh/Ynv0gtECgYEAyOZg95/kte0jpgUEgwuMrzkhY/AaUJULFuR5MkyvReEbtSBQwV5tx60+T95PHNiFooWWVXiLMsAgyI2IbkxVR1Pzdri3gWK5CTfqb7kLuaj/B7SGvBa2Sxo478KS5K8tBBBWkITqo+wLC0mn3uZi1dyMWO1zopTA+KtEGF2dtGQ=".parse().unwrap();

        let enc_master_key = "4.dxbd5OMwi/Avy7DQxvLV+Z7kDJgHBtg/jAbgYNO7QU0Zii4rLFNco2lS5aS9z42LTZHc2p5HYwn2ZwkZNfHsQ6//d5q40MDgGYJMKBXOZP62ZHhct1XsvYBmtcUtIOm5j2HSjt2pjEuGAc1LbyGIWRJJQ3Lp1ULbL2m71I+P23GF36JyOM8SUWvpvxE/3+qqVhRFPG2VqMCYa2kLLxwVfUmpV+KKjX1TXsrq6pfJIwHNwHw4h7MSfD8xTy2bx4MiBt638Z9Vt1pGsSQkh9RgPvCbnhuCpZQloUgJ8ByLVEcrlKx3yaaxiQXvte+ZhuOI7rGdjmoVoOzisooje4JgYw==".parse().unwrap();
        let enc_user_key = "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=".parse().unwrap();
        let dec =
            auth_request_decrypt_master_key(private_key, enc_master_key, enc_user_key).unwrap();

        assert_eq!(
            &dec.to_encoded().to_vec(),
            &[
                109, 128, 172, 147, 206, 123, 134, 95, 16, 36, 155, 113, 201, 18, 186, 230, 216,
                212, 173, 188, 74, 11, 134, 131, 137, 242, 105, 178, 105, 126, 52, 139, 248, 91,
                215, 21, 128, 91, 226, 222, 165, 67, 251, 34, 83, 81, 77, 147, 225, 76, 13, 41,
                102, 45, 183, 218, 106, 89, 254, 208, 251, 101, 130, 10,
            ]
        );
    }

    #[tokio::test]
    async fn test_device_login() {
        let kdf = Kdf::PBKDF2 {
            iterations: NonZeroU32::new(600_000).unwrap(),
        };
        let email = "test@bitwarden.com";

        let user_key = "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=".parse().unwrap();
        let private_key: EncString = "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4=".parse().unwrap();

        // Initialize an existing client which is unlocked
        let existing_device = Client::new(None);
        existing_device
            .internal
            .initialize_user_crypto_master_password_unlock(
                "asdfasdfasdf".to_string(),
                MasterPasswordUnlockData {
                    kdf: kdf.clone(),
                    master_key_wrapped_user_key: user_key,
                    salt: email.to_string(),
                    contained_key_id: None,
                },
                WrappedAccountCryptographicState::V1 {
                    private_key: private_key.clone(),
                },
                &None,
            )
            .unwrap();

        // Initialize a new device which will request to be logged in
        let new_device = Client::new_test(None);

        // Initialize an auth request, and approve it on the existing device
        let keys = make_auth_request_keys();
        let approved_req = encapsulate_user_key(&existing_device, &keys.public_key).unwrap();

        // Unlock the vault using the approved request
        new_device
            .crypto()
            .initialize_user_crypto(InitUserCryptoRequest {
                user_id: Some(UserId::new_v4()),
                kdf_params: kdf,
                email: email.to_owned(),
                account_cryptographic_state: WrappedAccountCryptographicState::V1 { private_key },
                method: InitUserCryptoMethod::AuthRequest {
                    request_private_key: keys.private_key.to_der().unwrap().as_ref().into(),
                    method: AuthRequestMethod::UserKey {
                        protected_user_key: approved_req,
                    },
                },
                upgrade_token: None,
            })
            .await
            .unwrap();

        // We can validate that the vault is unlocked correctly by confirming the user key is the
        // same

        let existing_key = {
            let key_store = existing_device.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_base64()
        };

        let new_key = {
            let key_store = new_device.internal.get_key_store();
            let ctx = key_store.context();
            #[allow(deprecated)]
            ctx.dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap()
                .to_base64()
        };

        assert_eq!(existing_key, new_key);
    }
}
