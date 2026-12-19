use std::fmt;

use bitwarden_access_token::{AccessTokenKind, make_access_token_secrets};
use bitwarden_api_api::models::AccessTokenCreateRequestModel;
use bitwarden_core::require;
use bitwarden_crypto::PrimitiveEncryptable;
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use super::{AccessTokensClient, decrypt_name, parse_optional_date};
use crate::{
    error::{SecretsManagerError, validate_only_whitespaces},
    machine_accounts::machine_account_org_key,
};

/// Mints a new access token for a machine account.
#[derive(Serialize, Deserialize, Debug, JsonSchema, Validate)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokenCreateRequest {
    /// Organization that owns the machine account
    pub organization_id: Uuid,
    /// Machine account the token authenticates as
    pub machine_account_id: Uuid,
    /// Plaintext name, encrypted with the organization key before it is sent
    #[validate(length(min = 1, max = 200), custom(function = validate_only_whitespaces))]
    pub name: String,
    /// Expiry; `None` never expires
    pub expire_at: Option<DateTime<Utc>>,
}

/// The newly minted token. `access_token` is only available here; the server cannot return it
/// again.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessTokenCreateResponse {
    pub id: Uuid,
    pub name: String,
    pub expire_at: Option<DateTime<Utc>>,
    pub creation_date: DateTime<Utc>,
    /// The full `0.<id>.<client-secret>:<key>` token
    pub access_token: String,
}

impl fmt::Debug for AccessTokenCreateResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokenCreateResponse")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("expire_at", &self.expire_at)
            .field("creation_date", &self.creation_date)
            .finish_non_exhaustive()
    }
}

impl AccessTokensClient {
    /// Mints a new access token for a machine account. The machine account must belong to the
    /// given organization. The full token is only returned here; the server cannot return it
    /// again.
    pub async fn create(
        &self,
        input: &AccessTokenCreateRequest,
    ) -> Result<AccessTokenCreateResponse, SecretsManagerError> {
        input.validate()?;
        let key = machine_account_org_key(
            &self.api_configurations,
            &self.key_store,
            input.machine_account_id,
            input.organization_id,
        )
        .await?;

        let (secrets, name) = {
            let mut ctx = self.key_store.context();
            let secrets =
                make_access_token_secrets(&mut ctx, key, AccessTokenKind::SecretsManager)?;
            let name = input.name.trim().encrypt(&mut ctx, key)?.to_string();
            (secrets, name)
        };

        let request = AccessTokenCreateRequestModel {
            name,
            encrypted_payload: secrets.encrypted_payload.to_string(),
            key: secrets.key.to_string(),
            expire_at: input.expire_at.map(|d| d.to_rfc3339()),
        };

        let res = self
            .api_configurations
            .api_client
            .service_accounts_api()
            .create_access_token(input.machine_account_id, Some(request))
            .await?;

        let id = require!(res.id);
        let client_secret = require!(res.client_secret);

        Ok(AccessTokenCreateResponse {
            id,
            name: decrypt_name(&self.key_store, key, res.name)?,
            expire_at: parse_optional_date(res.expire_at)?,
            creation_date: require!(res.creation_date).parse()?,
            access_token: secrets.into_token(id, &client_secret),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bitwarden_crypto::EncString;
    use serde_json::{Value, json};
    use uuid::Uuid;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use super::*;
    use crate::org_key::test_support::{client_with_org_key, decrypt, encrypt};

    async fn mount_machine_account(server: &MockServer, machine_account: Uuid, org: Uuid) {
        Mock::given(method("GET"))
            .and(path(format!("/service-accounts/{machine_account}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": machine_account,
                "organizationId": org,
            })))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn create_rejects_an_organization_the_machine_account_is_not_in() {
        let server = MockServer::start().await;
        let org = Uuid::new_v4();
        let other_org = Uuid::new_v4();
        let machine_account = Uuid::new_v4();
        let client = client_with_org_key(&server, org);
        mount_machine_account(&server, machine_account, other_org).await;

        let err = client
            .access_tokens()
            .create(&AccessTokenCreateRequest {
                organization_id: org,
                machine_account_id: machine_account,
                name: "ci".to_string(),
                expire_at: None,
            })
            .await
            .unwrap_err();

        assert!(matches!(err, SecretsManagerError::InvalidRequest(_)));
        let requests = server.received_requests().await.unwrap();
        assert!(requests.iter().all(|r| r.method.as_str() == "GET"));
    }

    #[tokio::test]
    async fn create_mints_a_token_the_login_parser_accepts() {
        let server = MockServer::start().await;
        let org = Uuid::new_v4();
        let machine_account = Uuid::new_v4();
        let token_id = Uuid::new_v4();
        let client = client_with_org_key(&server, org);
        let stored_name = encrypt(&client, org, "ci");
        mount_machine_account(&server, machine_account, org).await;

        Mock::given(method("POST"))
            .and(path(format!(
                "/service-accounts/{machine_account}/access-tokens"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": token_id,
                "name": stored_name,
                "clientSecret": "s3cr3t",
                "expireAt": null,
                "creationDate": "2026-12-09T10:00:00Z",
                "revisionDate": "2026-12-09T10:00:00Z",
            })))
            .expect(1)
            .mount(&server)
            .await;

        let res = client
            .access_tokens()
            .create(&AccessTokenCreateRequest {
                organization_id: org,
                machine_account_id: machine_account,
                name: " ci ".to_string(),
                expire_at: None,
            })
            .await
            .unwrap();

        assert_eq!(res.id, token_id);
        assert_eq!(res.name, "ci");
        assert!(
            res.access_token
                .starts_with(&format!("0.{token_id}.s3cr3t:"))
        );
        assert!(!format!("{res:?}").contains("s3cr3t"));

        let parsed = bitwarden_core::auth::AccessToken::from_str(&res.access_token).unwrap();
        assert_eq!(parsed.access_token_id, token_id);
        assert_eq!(parsed.client_secret, "s3cr3t");
        bitwarden_access_token::AccessToken::parse(
            &res.access_token,
            AccessTokenKind::SecretsManager,
        )
        .unwrap();

        let requests = server.received_requests().await.unwrap();
        let post = requests
            .iter()
            .find(|r| r.method.as_str() == "POST")
            .unwrap();
        let body: Value = post.body_json().unwrap();
        assert_eq!(decrypt(&client, org, body["name"].as_str().unwrap()), "ci");
        assert!(
            body["encryptedPayload"]
                .as_str()
                .unwrap()
                .parse::<EncString>()
                .is_ok()
        );
        assert!(body["key"].as_str().unwrap().parse::<EncString>().is_ok());
        assert_eq!(body["expireAt"], Value::Null);
    }
}
