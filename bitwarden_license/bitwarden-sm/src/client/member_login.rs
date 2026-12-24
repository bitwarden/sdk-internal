//! Sign in as an organization member with a personal API key.

use std::collections::HashMap;

use bitwarden_auth::login::{login_via_api_key::ApiKeyLoginRequest, models::LoginDeviceRequest};
use bitwarden_core::{
    DeviceType, OrganizationId,
    auth::login::{ApiKeyUnlock, ApiKeyUnlockLoginRequest, LoginError},
    key_management::crypto::InitOrgCryptoRequest,
};
use bitwarden_crypto::UnsignedSharedKey;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{SecretsManagerClient, error::SecretsManagerError};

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
    /// Unlock with the organization's Key Connector.
    KeyConnector {
        /// Expected Key Connector URL. The organization's URL returned by the server is used, and
        /// sign-in fails if this differs from it. Only needed for servers that don't return the
        /// Key Connector option for API key logins.
        #[serde(default)]
        key_connector_url: Option<String>,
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
            MemberUnlock::KeyConnector { key_connector_url } => f
                .debug_struct("KeyConnector")
                .field("key_connector_url", key_connector_url)
                .finish(),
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

impl MemberLoginRequest {
    fn to_core_request(&self) -> ApiKeyUnlockLoginRequest {
        let unlock = match &self.unlock {
            MemberUnlock::MasterPassword { password } => ApiKeyUnlock::MasterPassword {
                password: password.clone(),
            },
            MemberUnlock::KeyConnector { key_connector_url } => ApiKeyUnlock::KeyConnector {
                key_connector_url: key_connector_url.clone(),
            },
        };
        ApiKeyUnlockLoginRequest {
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            unlock,
        }
    }
}

impl SecretsManagerClient {
    /// Sign in with a member's personal API key, unlock the account and load the keys of every
    /// organization the member belongs to.
    pub async fn login_member(
        &self,
        request: &MemberLoginRequest,
    ) -> Result<MemberLoginResponse, SecretsManagerError> {
        let response = self
            .client
            .auth()
            .login_api_key_with_unlock(&request.to_core_request())
            .await?;

        if response.force_password_reset || response.reset_master_password {
            return Err(SecretsManagerError::InvalidRequest(
                "the account must update its master password before signing in".to_string(),
            ));
        }
        if !response.authenticated {
            return Err(LoginError::AuthenticationFailed.into());
        }

        // Renew with the same device details the core API key login sends.
        self.token_handler.set_user_api_key(ApiKeyLoginRequest {
            client_id: request.client_id.clone(),
            client_secret: request.client_secret.clone(),
            device: LoginDeviceRequest {
                device_type: DeviceType::SDK,
                device_identifier: "b86dd6ab-4265-4ddf-a7f1-eb28d5677f33".to_string(),
                device_name: "firefox".to_string(),
                device_push_token: None,
            },
        });

        let config = self.client.internal.get_api_configurations();
        let profile = config.api_client.accounts_api().get_profile().await?;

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
            .map_err(LoginError::from)?;

        Ok(MemberLoginResponse { organization_ids })
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::{ClientSettings, DeviceType};
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

    use super::*;

    const USER_PRIVATE_KEY: &str = "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4=";
    const MASTER_KEY_WRAPPED_USER_KEY: &str = "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=";
    const ORG_KEY: &str = "4.rY01mZFXHOsBAg5Fq4gyXuklWfm6mQASm42DJpx05a+e2mmp+P5W6r54WU2hlREX0uoTxyP91bKKwickSPdCQQ58J45LXHdr9t2uzOYyjVzpzebFcdMw1eElR9W2DW8wEk9+mvtWvKwu7yTebzND+46y1nRMoFydi5zPVLSlJEf81qZZ4Uh1UUMLwXz+NRWfixnGXgq2wRq1bH0n3mqDhayiG4LJKgGdDjWXC8W8MMXDYx24SIJrJu9KiNEMprJE+XVF9nQVNijNAjlWBqkDpsfaWTUfeVLRLctfAqW1blsmIv4RQ91PupYJZDNc8nO9ZTF3TEVM+2KHoxzDJrLs2Q==";
    const ORG_ID: &str = "1bc9ac1e-f5aa-45f2-94bf-b181009709b8";

    fn client_for(server: &MockServer) -> SecretsManagerClient {
        SecretsManagerClient::new(Some(ClientSettings {
            identity_url: format!("http://{}/identity", server.address()),
            api_url: format!("http://{}/api", server.address()),
            user_agent: "Bitwarden Rust-SDK [TEST]".into(),
            device_type: DeviceType::SDK,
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
            "Kdf": 0,
            "KdfIterations": 600000,
            "ResetMasterPassword": false,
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

    #[test]
    fn master_password_request_maps_to_core_unlock() {
        let request = password_request().to_core_request();
        assert!(matches!(
            request.unlock,
            ApiKeyUnlock::MasterPassword { .. }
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
            client.org_key(OrganizationId::new(org_id)),
            Err(SecretsManagerError::MissingOrganizationKey(_))
        ));

        let response = client.login_member(&password_request()).await.unwrap();

        assert_eq!(response.organization_ids, vec![org_id]);
        assert!(client.org_key(OrganizationId::new(org_id)).is_ok());
    }

    #[tokio::test]
    async fn login_member_requires_authenticated_response() {
        let server = MockServer::start().await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_client",
                "error_description": "invalid_client"
            })))
            .mount(&server)
            .await;

        let client = client_for(&server);
        assert!(client.login_member(&password_request()).await.is_err());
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
    fn unlock_fields_are_camel_case() {
        let key_connector: MemberUnlock = serde_json::from_value(serde_json::json!({
            "keyConnector": { "keyConnectorUrl": "https://kc.example.com" }
        }))
        .unwrap();
        assert!(matches!(
            key_connector,
            MemberUnlock::KeyConnector { key_connector_url: Some(url) } if url == "https://kc.example.com"
        ));

        assert!(
            serde_json::from_value::<MemberUnlock>(serde_json::json!({
                "keyConnector": { "key_connector_url": "https://kc.example.com" }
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
            ..Default::default()
        }));
        assert!(client.login_member(&password_request()).await.is_err());
    }
}
