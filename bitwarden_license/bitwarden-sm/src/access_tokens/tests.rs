use std::str::FromStr;

use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

use super::*;
use crate::client_management::test_support::{client_with_org_key, decrypt, encrypt};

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
    bitwarden_access_token::AccessToken::parse(&res.access_token, AccessTokenKind::SecretsManager)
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

#[tokio::test]
async fn list_decrypts_names() {
    let server = MockServer::start().await;
    let org = Uuid::new_v4();
    let machine_account = Uuid::new_v4();
    let client = client_with_org_key(&server, org);

    Mock::given(method("GET"))
        .and(path(format!(
            "/service-accounts/{machine_account}/access-tokens"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{
                "id": Uuid::new_v4(),
                "name": encrypt(&client, org, "deploy"),
                "scopes": ["api.secrets"],
                "expireAt": "2027-01-01T00:00:00Z",
                "creationDate": "2026-12-09T10:00:00Z",
                "revisionDate": "2026-12-09T10:00:00Z",
            }]
        })))
        .mount(&server)
        .await;

    let res = client
        .access_tokens()
        .list(&AccessTokensListRequest {
            organization_id: org,
            machine_account_id: machine_account,
        })
        .await
        .unwrap();

    assert_eq!(res.data.len(), 1);
    assert_eq!(res.data[0].name, "deploy");
    assert_eq!(res.data[0].scopes, vec!["api.secrets".to_string()]);
    assert!(res.data[0].expire_at.is_some());
}

#[tokio::test]
async fn revoke_posts_ids() {
    let server = MockServer::start().await;
    let machine_account = Uuid::new_v4();
    let id = Uuid::new_v4();
    let client = client_with_org_key(&server, Uuid::new_v4());

    Mock::given(method("POST"))
        .and(path(format!(
            "/service-accounts/{machine_account}/access-tokens/revoke"
        )))
        .and(wiremock::matchers::body_json(json!({ "ids": [id] })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    client
        .access_tokens()
        .revoke(&AccessTokensRevokeRequest {
            machine_account_id: machine_account,
            ids: vec![id],
        })
        .await
        .unwrap();
}
