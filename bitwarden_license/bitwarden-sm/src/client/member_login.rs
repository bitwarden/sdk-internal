//! Sign in as an organization member with a personal API key.

use std::collections::HashMap;

use bitwarden_auth::{
    AuthClient,
    login::{
        login_via_api_key::{ApiKeyLoginError, ApiKeyLoginRequest},
        models::{LoginDeviceRequest, LoginResponse, LoginSuccessResponse},
    },
};
use bitwarden_core::{
    DeviceType, OrganizationId, UserId,
    auth::TokenHandler,
    client::encryption_settings::EncryptionSettingsError,
    key_management::{
        MasterPasswordUnlockData,
        crypto::{InitOrgCryptoRequest, InitUserCryptoMethod, InitUserCryptoRequest},
    },
};
use bitwarden_crypto::UnsignedSharedKey;
use bitwarden_unlock::{UnlockClientExt, UnlockError, UnlockMethod};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{SecretsManagerClient, error::SecretsManagerError};

const DEVICE_NAME: &str = "Bitwarden Secrets Manager SDK";

/// Sign in with a member's personal API key.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberLoginRequest {
    /// Personal API key client_id (`user.<id>`)
    pub client_id: String,
    /// Personal API key client_secret
    pub client_secret: String,
    /// How to unlock the account
    pub unlock: MemberUnlock,
}

impl MemberLoginRequest {
    /// Builds the API key login request sent to the identity service for this member.
    fn to_api_key_login_request(&self, device_identifier: &str) -> ApiKeyLoginRequest {
        ApiKeyLoginRequest {
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            device: LoginDeviceRequest {
                device_type: DeviceType::SDK,
                device_identifier: device_identifier.to_string(),
                device_name: DEVICE_NAME.to_string(),
                device_push_token: None,
            },
        }
    }
}

/// How to unlock the member's account after signing in.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum MemberUnlock {
    /// Unlock with the master password.
    MasterPassword {
        /// Master password
        password: String,
    },
}

impl std::fmt::Debug for MemberLoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberLoginRequest")
            .field("client_id", &self.client_id)
            .field("unlock", &self.unlock)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for MemberUnlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemberUnlock::MasterPassword { .. } => {
                f.debug_struct("MasterPassword").finish_non_exhaustive()
            }
        }
    }
}

/// Result of a member sign-in.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MemberLoginResponse {
    /// Organizations whose keys were loaded
    pub organization_ids: Vec<Uuid>,
}

/// Errors from signing in as an organization member.
#[derive(Debug, thiserror::Error)]
pub enum MemberLoginError {
    /// [`ClientSettings::device_identifier`] isn't set. The server tells a member's devices apart
    /// by this identifier, so each installation must generate one and keep it.
    ///
    /// [`ClientSettings::device_identifier`]: bitwarden_core::ClientSettings::device_identifier
    #[error("A device identifier must be configured to sign in as a member")]
    MissingDeviceIdentifier,
    /// The server rejected the API key, or the request failed.
    #[error(transparent)]
    ApiKey(#[from] ApiKeyLoginError),
    /// The account must change its master password in a Bitwarden client first.
    #[error("The account must update its master password before signing in")]
    PasswordResetRequired,
    /// The account has no master password, for example because it uses Key Connector or
    /// trusted devices.
    #[error("The account has no master password, so it can't be unlocked with one")]
    NoMasterPassword,
    /// The server response didn't include the account keys (`AccountKeys`).
    #[error("The server response didn't include the account keys (AccountKeys)")]
    MissingAccountKeys,
    /// The profile response didn't include the user's ID.
    #[error("The profile response didn't include the user ID")]
    MissingUserId,
    /// Unlocking the account failed, for example because the master password is wrong.
    #[error(transparent)]
    Unlock(#[from] UnlockError),
    /// Loading the organization keys failed.
    #[error(transparent)]
    OrganizationKeys(#[from] EncryptionSettingsError),
}

impl SecretsManagerClient {
    /// Sign in with a member's personal API key, unlock the account and load the keys of every
    /// organization the member belongs to.
    ///
    /// Requires [`ClientSettings::device_identifier`]: a stable identifier the caller generates
    /// once per installation and persists. Without it this returns
    /// [`MemberLoginError::MissingDeviceIdentifier`] before contacting the server.
    ///
    /// [`ClientSettings::device_identifier`]: bitwarden_core::ClientSettings::device_identifier
    pub async fn login_member(
        &self,
        request: &MemberLoginRequest,
    ) -> Result<MemberLoginResponse, SecretsManagerError> {
        let device_identifier = self
            .device_identifier
            .as_deref()
            .ok_or(MemberLoginError::MissingDeviceIdentifier)?;

        let LoginResponse::Authenticated(response) = AuthClient::new(self.client.clone())
            .login()
            .login_via_api_key(request.to_api_key_login_request(device_identifier))
            .await
            .map_err(MemberLoginError::from)?;

        if response.force_password_reset == Some(true) {
            return Err(MemberLoginError::PasswordResetRequired.into());
        }
        let master_password_unlock = response
            .user_decryption_options
            .master_password_unlock
            .clone()
            .ok_or(MemberLoginError::NoMasterPassword)?;

        self.token_handler
            .set_tokens(
                response.access_token.clone(),
                response.refresh_token.clone(),
                response.expires_in,
            )
            .await;
        self.token_handler
            .set_user_api_key(request.to_api_key_login_request(device_identifier));

        let config = self.client.internal.get_api_configurations();
        let profile = config.api_client.accounts_api().get_profile().await?;
        let user_id = profile.id.ok_or(MemberLoginError::MissingUserId)?;

        self.unlock_member(
            request,
            &response,
            master_password_unlock,
            UserId::new(user_id),
        )
        .await?;

        // TODO(PM-42649): Remove this once the SDK decrypts organization keys itself.
        let organization_keys = profile
            .organizations
            .unwrap_or_default()
            .into_iter()
            .filter_map(|org| Some((org.id?, org.key?)))
            .map(|(id, key)| Ok((OrganizationId::new(id), key.parse::<UnsignedSharedKey>()?)))
            .collect::<Result<HashMap<_, _>, SecretsManagerError>>()?;

        let organization_ids = organization_keys.keys().map(|id| (*id).into()).collect();

        self.client
            .crypto()
            .initialize_org_crypto(InitOrgCryptoRequest { organization_keys })
            .await
            .map_err(MemberLoginError::from)?;

        Ok(MemberLoginResponse { organization_ids })
    }

    async fn unlock_member(
        &self,
        request: &MemberLoginRequest,
        response: &LoginSuccessResponse,
        master_password_unlock: MasterPasswordUnlockData,
        user_id: UserId,
    ) -> Result<(), MemberLoginError> {
        let MemberUnlock::MasterPassword { password } = &request.unlock;

        let account_cryptographic_state = response
            .wrapped_account_crypto_state
            .clone()
            .ok_or(MemberLoginError::MissingAccountKeys)?;

        self.client
            .unlock()
            .unlock(UnlockMethod::Legacy(InitUserCryptoRequest {
                user_id: Some(user_id),
                kdf_params: master_password_unlock.kdf.clone(),
                email: master_password_unlock.salt.clone(),
                account_cryptographic_state,
                method: InitUserCryptoMethod::MasterPasswordUnlock {
                    password: password.clone(),
                    master_password_unlock,
                },
                upgrade_token: None,
            }))
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::ClientSettings;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

    use super::*;

    const USER_PRIVATE_KEY: &str = "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4=";
    const USER_PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Ww2chogqCpaAR7Uw448am4b7vDFXiM5kXjFlGfXBlrAdAqTTggEvTDlMNYqPlCo+mBM6iFmTTUY9rpZBvFskMnKvsvpJ47/fehAH2o2e3Ulv/5NFevaVCMCmpkBDtbMbO1A4a3btdRtCP8DsKWMefHauEpaoLxNTLWnOIZVfCMjsSgx2EvULHAZPTtbFwm4+UVKniM4ds4jvOsD85h4jn2aLs/jWJXFfxN8iVSqEqpC2TBvsPdyHb49xQoWWfF0Z6BiNqeNGKEU9Uos1pjL+kzhEzzSpH31PZT/ufJ/oo4+93wrUt57hb6f0jxiXhwd5yQ+9F6wVwpbfkq0IwhjOwIDAQAB";
    const MASTER_KEY_WRAPPED_USER_KEY: &str = "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=";
    const ORG_KEY: &str = "4.rY01mZFXHOsBAg5Fq4gyXuklWfm6mQASm42DJpx05a+e2mmp+P5W6r54WU2hlREX0uoTxyP91bKKwickSPdCQQ58J45LXHdr9t2uzOYyjVzpzebFcdMw1eElR9W2DW8wEk9+mvtWvKwu7yTebzND+46y1nRMoFydi5zPVLSlJEf81qZZ4Uh1UUMLwXz+NRWfixnGXgq2wRq1bH0n3mqDhayiG4LJKgGdDjWXC8W8MMXDYx24SIJrJu9KiNEMprJE+XVF9nQVNijNAjlWBqkDpsfaWTUfeVLRLctfAqW1blsmIv4RQ91PupYJZDNc8nO9ZTF3TEVM+2KHoxzDJrLs2Q==";
    const ORG_ID: &str = "1bc9ac1e-f5aa-45f2-94bf-b181009709b8";

    fn client_for(server: &MockServer) -> SecretsManagerClient {
        SecretsManagerClient::new(Some(ClientSettings {
            identity_url: format!("http://{}/identity", server.address()),
            api_url: format!("http://{}/api", server.address()),
            user_agent: "Bitwarden Rust-SDK [TEST]".into(),
            device_type: DeviceType::SDK,
            device_identifier: Some("test-device".to_string()),
            ..Default::default()
        }))
    }

    fn identity_response() -> serde_json::Value {
        serde_json::json!({
            "access_token": "member-token",
            "expires_in": 3600,
            "token_type": "Bearer",
            "scope": "api",
            "Key": MASTER_KEY_WRAPPED_USER_KEY,
            "PrivateKey": USER_PRIVATE_KEY,
            "AccountKeys": {
                "publicKeyEncryptionKeyPair": {
                    "wrappedPrivateKey": USER_PRIVATE_KEY,
                    "publicKey": USER_PUBLIC_KEY,
                    "Object": "publicKeyEncryptionKeyPair"
                },
                "Object": "privateKeys"
            },
            "Kdf": 0,
            "KdfIterations": 600000,
            "ForcePasswordReset": false,
            "UserDecryptionOptions": {
                "HasMasterPassword": true,
                "MasterPasswordUnlock": {
                    "Kdf": { "KdfType": 0, "Iterations": 600000 },
                    "MasterKeyEncryptedUserKey": MASTER_KEY_WRAPPED_USER_KEY,
                    "Salt": "test@bitwarden.com"
                }
            }
        })
    }

    fn password_request() -> MemberLoginRequest {
        MemberLoginRequest {
            client_id: "user.060000fb-0922-4dd3-b170-6e15cb5df8c8".to_string(),
            client_secret: "secret".to_string(),
            unlock: MemberUnlock::MasterPassword {
                password: "asdfasdfasdf".to_string(),
            },
        }
    }

    async fn mount_identity(server: &MockServer, response: serde_json::Value) {
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn login_member_sends_the_api_key_and_device_to_identity() {
        let server = MockServer::start().await;
        mount_identity(&server, identity_response()).await;
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/api/accounts/profile"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": "profile",
                "id": "060000fb-0922-4dd3-b170-6e15cb5df8c8",
                "organizations": []
            })))
            .mount(&server)
            .await;

        let client = SecretsManagerClient::new(Some(ClientSettings {
            identity_url: format!("http://{}/identity", server.address()),
            api_url: format!("http://{}/api", server.address()),
            device_identifier: Some("my-device".to_string()),
            ..Default::default()
        }));
        client.login_member(&password_request()).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        let body: HashMap<String, String> =
            serde_urlencoded::from_bytes(&requests[0].body).unwrap();
        assert_eq!(body["grant_type"], "client_credentials");
        assert_eq!(body["scope"], "api");
        assert_eq!(
            body["client_id"],
            "user.060000fb-0922-4dd3-b170-6e15cb5df8c8"
        );
        assert_eq!(body["client_secret"], "secret");
        assert_eq!(body["deviceType"], "SDK");
        assert_eq!(body["deviceIdentifier"], "my-device");
        assert_eq!(body["deviceName"], DEVICE_NAME);
    }

    #[tokio::test]
    async fn login_member_without_master_password_fails() {
        let server = MockServer::start().await;
        let mut response = identity_response();
        response["UserDecryptionOptions"] = serde_json::json!({ "HasMasterPassword": false });
        mount_identity(&server, response).await;

        let err = client_for(&server)
            .login_member(&password_request())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::NoMasterPassword)
        ));
    }

    #[tokio::test]
    async fn login_member_with_forced_password_reset_fails() {
        let server = MockServer::start().await;
        let mut response = identity_response();
        response["ForcePasswordReset"] = serde_json::json!(true);
        mount_identity(&server, response).await;

        let err = client_for(&server)
            .login_member(&password_request())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::PasswordResetRequired)
        ));
    }

    #[tokio::test]
    async fn login_member_without_account_keys_fails() {
        let server = MockServer::start().await;
        let mut response = identity_response();
        response.as_object_mut().unwrap().remove("AccountKeys");
        mount_identity(&server, response).await;
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/api/accounts/profile"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": "profile",
                "id": "060000fb-0922-4dd3-b170-6e15cb5df8c8",
                "organizations": []
            })))
            .mount(&server)
            .await;

        let err = client_for(&server)
            .login_member(&password_request())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::MissingAccountKeys)
        ));
    }

    #[tokio::test]
    async fn login_member_with_wrong_master_password_fails_to_unlock() {
        let server = MockServer::start().await;
        mount_identity(&server, identity_response()).await;
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/api/accounts/profile"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": "profile",
                "id": "060000fb-0922-4dd3-b170-6e15cb5df8c8",
                "organizations": []
            })))
            .mount(&server)
            .await;

        let mut request = password_request();
        request.unlock = MemberUnlock::MasterPassword {
            password: "wrong-password".to_string(),
        };
        let err = client_for(&server)
            .login_member(&request)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::Unlock(_))
        ));
    }

    #[tokio::test]
    async fn login_member_with_master_password_loads_org_keys() {
        let server = MockServer::start().await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/identity/connect/token"))
            .and(matchers::body_string_contains(
                "grant_type=client_credentials",
            ))
            .and(matchers::body_string_contains(
                "client_id=user.060000fb-0922-4dd3-b170-6e15cb5df8c8",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(identity_response()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/api/accounts/profile"))
            .and(matchers::header("Authorization", "Bearer member-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": "profile",
                "id": "060000fb-0922-4dd3-b170-6e15cb5df8c8",
                "organizations": [
                    { "id": ORG_ID, "key": ORG_KEY },
                    { "id": "2bc9ac1e-f5aa-45f2-94bf-b181009709b8" }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = client_for(&server);
        let org_id: Uuid = ORG_ID.parse().unwrap();

        assert!(matches!(
            client.require_org_key(OrganizationId::new(org_id)),
            Err(SecretsManagerError::MissingOrganizationKey(_))
        ));

        let response = client.login_member(&password_request()).await.unwrap();

        assert_eq!(response.organization_ids, vec![org_id]);
        assert!(client.require_org_key(OrganizationId::new(org_id)).is_ok());
    }

    #[tokio::test]
    async fn login_member_with_rejected_api_key_fails() {
        let server = MockServer::start().await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_client",
                "error_description": "invalid_client"
            })))
            .mount(&server)
            .await;

        let err = client_for(&server)
            .login_member(&password_request())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::ApiKey(
                ApiKeyLoginError::InvalidApiKey
            ))
        ));
    }

    #[test]
    fn debug_redacts_secrets() {
        let request = password_request();
        let debug = format!("{request:?}");
        assert!(debug.contains("user.060000fb-0922-4dd3-b170-6e15cb5df8c8"));
        assert!(!debug.contains("secret"));
        assert!(!debug.contains("asdfasdfasdf"));
    }

    #[test]
    fn unlock_is_an_externally_tagged_camel_case_enum() {
        let unlock: MemberUnlock = serde_json::from_value(serde_json::json!({
            "masterPassword": { "password": "asdfasdfasdf" }
        }))
        .unwrap();
        assert!(matches!(
            unlock,
            MemberUnlock::MasterPassword { password } if password == "asdfasdfasdf"
        ));

        assert!(
            serde_json::from_value::<MemberUnlock>(serde_json::json!({
                "keyConnector": {}
            }))
            .is_err()
        );
    }

    #[tokio::test]
    async fn login_member_sends_the_sdk_device_type_and_client_version_to_identity() {
        let server = MockServer::start().await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/identity/connect/token"))
            .and(matchers::header("Bitwarden-Client-Version", "2026.10.1"))
            .and(matchers::header("Device-Type", "21"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_client"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = SecretsManagerClient::new(Some(ClientSettings {
            identity_url: format!("http://{}/identity", server.address()),
            api_url: format!("http://{}/api", server.address()),
            bitwarden_client_version: Some("2026.10.1".to_string()),
            device_type: DeviceType::WindowsDesktop,
            device_identifier: Some("test-device".to_string()),
            ..Default::default()
        }));
        assert!(client.login_member(&password_request()).await.is_err());
    }

    #[tokio::test]
    async fn login_member_without_device_identifier_fails_before_contacting_the_server() {
        let server = MockServer::start().await;
        Mock::given(matchers::any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let client = SecretsManagerClient::new(Some(ClientSettings {
            identity_url: format!("http://{}/identity", server.address()),
            api_url: format!("http://{}/api", server.address()),
            ..Default::default()
        }));
        let err = client.login_member(&password_request()).await.unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::MissingDeviceIdentifier)
        ));
    }
}
