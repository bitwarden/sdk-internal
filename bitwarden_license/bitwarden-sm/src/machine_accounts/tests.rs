use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

use super::*;
use crate::client_management::test_support::{client_with_org_key, decrypt, encrypt};

fn model(id: Uuid, org: Uuid, name: String) -> Value {
    json!({
        "id": id,
        "organizationId": org,
        "name": name,
        "creationDate": "2026-12-09T10:00:00Z",
        "revisionDate": "2026-12-09T10:00:00Z",
    })
}

#[tokio::test]
async fn create_encrypts_and_decrypts_the_name() {
    let server = MockServer::start().await;
    let org = Uuid::new_v4();
    let id = Uuid::new_v4();
    let client = client_with_org_key(&server, org);

    Mock::given(method("POST"))
        .and(path(format!("/organizations/{org}/service-accounts")))
        .respond_with(ResponseTemplate::new(200).set_body_json(model(
            id,
            org,
            encrypt(&client, org, "ci"),
        )))
        .expect(1)
        .mount(&server)
        .await;

    let res = client
        .machine_accounts()
        .create(&MachineAccountCreateRequest {
            organization_id: org,
            name: "ci ".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(res.id, id);
    assert_eq!(res.name, "ci");

    let body: Value = server.received_requests().await.unwrap()[0]
        .body_json()
        .unwrap();
    assert_eq!(decrypt(&client, org, body["name"].as_str().unwrap()), "ci");
}

#[tokio::test]
async fn create_rejects_empty_name() {
    let server = MockServer::start().await;
    let org = Uuid::new_v4();
    let client = client_with_org_key(&server, org);
    let err = client
        .machine_accounts()
        .create(&MachineAccountCreateRequest {
            organization_id: org,
            name: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "name must not be empty");
}

#[tokio::test]
async fn list_decrypts_every_name() {
    let server = MockServer::start().await;
    let org = Uuid::new_v4();
    let client = client_with_org_key(&server, org);

    Mock::given(method("GET"))
        .and(path(format!("/organizations/{org}/service-accounts")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [
                model(Uuid::new_v4(), org, encrypt(&client, org, "a")),
                model(Uuid::new_v4(), org, encrypt(&client, org, "b")),
            ]
        })))
        .mount(&server)
        .await;

    let res = client
        .machine_accounts()
        .list(&MachineAccountsListRequest {
            organization_id: org,
        })
        .await
        .unwrap();
    let names: Vec<_> = res.data.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["a", "b"]);
}

#[tokio::test]
async fn delete_maps_per_id_errors() {
    let server = MockServer::start().await;
    let client = client_with_org_key(&server, Uuid::new_v4());
    let (ok, denied) = (Uuid::new_v4(), Uuid::new_v4());

    Mock::given(method("POST"))
        .and(path("/service-accounts/delete"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [
                { "id": ok, "error": null },
                { "id": denied, "error": "access denied" },
            ]
        })))
        .mount(&server)
        .await;

    let res = client
        .machine_accounts()
        .delete(MachineAccountsDeleteRequest {
            ids: vec![ok, denied],
        })
        .await
        .unwrap();
    assert_eq!(res.data[0].error, None);
    assert_eq!(res.data[1].error.as_deref(), Some("access denied"));
}

#[tokio::test]
async fn update_rejects_an_organization_the_machine_account_is_not_in() {
    let server = MockServer::start().await;
    let org = Uuid::new_v4();
    let machine_account = Uuid::new_v4();
    let client = client_with_org_key(&server, org);

    Mock::given(method("GET"))
        .and(path(format!("/service-accounts/{machine_account}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": machine_account,
            "organizationId": Uuid::new_v4(),
        })))
        .mount(&server)
        .await;

    let err = client
        .machine_accounts()
        .update(&MachineAccountPutRequest {
            id: machine_account,
            organization_id: org,
            name: "ci".to_string(),
        })
        .await
        .unwrap_err();

    assert!(matches!(err, SecretsManagerError::InvalidRequest(_)));
    let requests = server.received_requests().await.unwrap();
    assert!(requests.iter().all(|r| r.method.as_str() == "GET"));
}

#[tokio::test]
async fn get_and_update_return_not_found() {
    let server = MockServer::start().await;
    let org = Uuid::new_v4();
    let id = Uuid::new_v4();
    let client = client_with_org_key(&server, org);
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let err = client
        .machine_accounts()
        .get(&MachineAccountGetRequest { id })
        .await
        .unwrap_err();
    assert!(err.is_not_found());

    let err = client
        .machine_accounts()
        .update(&MachineAccountPutRequest {
            id,
            organization_id: org,
            name: "ci".to_string(),
        })
        .await
        .unwrap_err();
    assert!(err.is_not_found());
}
