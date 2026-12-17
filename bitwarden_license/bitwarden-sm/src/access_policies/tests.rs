use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, method, path},
};

use super::*;
use crate::client_management::test_support::{client_with_org_key, encrypt};

fn entry(grantee_id: Uuid, read: bool, write: bool) -> AccessPolicyEntry {
    AccessPolicyEntry {
        grantee_id,
        read,
        write,
    }
}

fn people_response(user: Uuid, group: Uuid) -> Value {
    json!({
        "userAccessPolicies": [{ "organizationUserId": user, "read": true, "write": false }],
        "groupAccessPolicies": [{ "groupId": group, "read": true, "write": true }],
    })
}

#[tokio::test]
async fn project_put_maps_each_list_from_the_put_responses() {
    let server = MockServer::start().await;
    let project = Uuid::new_v4();
    let (user, group, machine_account) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let client = client_with_org_key(&server, Uuid::new_v4());

    let people_path = format!("/projects/{project}/access-policies/people");
    let sa_path = format!("/projects/{project}/access-policies/service-accounts");

    Mock::given(method("PUT"))
        .and(path(people_path.clone()))
        .and(body_json(json!({
            "userAccessPolicyRequests": [{ "granteeId": user, "read": true, "write": false }],
            "groupAccessPolicyRequests": [{ "granteeId": group, "read": true, "write": true }],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(people_response(user, group)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(sa_path.clone()))
        .and(body_json(json!({
            "serviceAccountAccessPolicyRequests": [
                { "granteeId": machine_account, "read": true, "write": false }
            ],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "serviceAccountAccessPolicies": [
                { "serviceAccountId": machine_account, "read": true, "write": false }
            ],
        })))
        .expect(1)
        .mount(&server)
        .await;

    let res = client
        .access_policies()
        .put(&AccessPoliciesPutRequest {
            target_type: AccessPolicyTargetType::Project,
            target_id: project,
            policies: AccessPolicies {
                users: vec![entry(user, true, false)],
                groups: vec![entry(group, true, true)],
                machine_accounts: vec![entry(machine_account, true, false)],
            },
        })
        .await
        .unwrap();

    assert_eq!(
        res,
        AccessPolicies {
            users: vec![entry(user, true, false)],
            groups: vec![entry(group, true, true)],
            machine_accounts: vec![entry(machine_account, true, false)],
        }
    );
}

#[tokio::test]
async fn project_put_sends_empty_lists_to_clear_them() {
    let server = MockServer::start().await;
    let project = Uuid::new_v4();
    let machine_account = Uuid::new_v4();
    let client = client_with_org_key(&server, Uuid::new_v4());

    Mock::given(method("PUT"))
        .and(path(format!(
            "/projects/{project}/access-policies/service-accounts"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/projects/{project}/access-policies/people")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    client
        .access_policies()
        .put(&AccessPoliciesPutRequest {
            target_type: AccessPolicyTargetType::Project,
            target_id: project,
            policies: AccessPolicies {
                machine_accounts: vec![entry(machine_account, true, true)],
                ..Default::default()
            },
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn project_put_updates_machine_accounts_before_people() {
    let server = MockServer::start().await;
    let project = Uuid::new_v4();
    let client = client_with_org_key(&server, Uuid::new_v4());

    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    client
        .access_policies()
        .put(&AccessPoliciesPutRequest {
            target_type: AccessPolicyTargetType::Project,
            target_id: project,
            policies: AccessPolicies::default(),
        })
        .await
        .unwrap();

    let puts: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method.as_str() == "PUT")
        .map(|r| r.url.path().to_string())
        .collect();
    assert_eq!(
        puts,
        vec![
            format!("/projects/{project}/access-policies/service-accounts"),
            format!("/projects/{project}/access-policies/people"),
        ]
    );
}

#[tokio::test]
async fn project_put_succeeds_when_the_caller_can_no_longer_read_the_project() {
    let server = MockServer::start().await;
    let project = Uuid::new_v4();
    let (user, group) = (Uuid::new_v4(), Uuid::new_v4());
    let client = client_with_org_key(&server, Uuid::new_v4());

    Mock::given(method("PUT"))
        .and(path(format!(
            "/projects/{project}/access-policies/service-accounts"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/projects/{project}/access-policies/people")))
        .respond_with(ResponseTemplate::new(200).set_body_json(people_response(user, group)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let res = client
        .access_policies()
        .put(&AccessPoliciesPutRequest {
            target_type: AccessPolicyTargetType::Project,
            target_id: project,
            policies: AccessPolicies {
                users: vec![entry(user, true, false)],
                groups: vec![entry(group, true, true)],
                machine_accounts: Vec::new(),
            },
        })
        .await
        .unwrap();

    assert_eq!(res.users, vec![entry(user, true, false)]);
    assert_eq!(res.groups, vec![entry(group, true, true)]);
}

#[tokio::test]
async fn machine_account_put_succeeds_when_the_caller_can_no_longer_read_it() {
    let server = MockServer::start().await;
    let machine_account = Uuid::new_v4();
    let (user, group) = (Uuid::new_v4(), Uuid::new_v4());
    let client = client_with_org_key(&server, Uuid::new_v4());

    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200).set_body_json(people_response(user, group)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let res = client
        .access_policies()
        .put(&AccessPoliciesPutRequest {
            target_type: AccessPolicyTargetType::MachineAccount,
            target_id: machine_account,
            policies: AccessPolicies {
                users: vec![entry(user, true, false)],
                groups: vec![entry(group, true, true)],
                machine_accounts: Vec::new(),
            },
        })
        .await
        .unwrap();

    assert_eq!(res.users, vec![entry(user, true, false)]);
}

#[tokio::test]
async fn machine_account_grantees_on_machine_account_are_rejected_before_any_request() {
    let server = MockServer::start().await;
    let client = client_with_org_key(&server, Uuid::new_v4());

    let err = client
        .access_policies()
        .put(&AccessPoliciesPutRequest {
            target_type: AccessPolicyTargetType::MachineAccount,
            target_id: Uuid::new_v4(),
            policies: AccessPolicies {
                machine_accounts: vec![entry(Uuid::new_v4(), true, false)],
                ..Default::default()
            },
        })
        .await
        .unwrap_err();
    assert!(matches!(err, SecretsManagerError::InvalidRequest(_)));
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[test]
fn put_lists_are_required() {
    let missing = json!({ "users": [], "groups": [] });
    assert!(serde_json::from_value::<AccessPolicies>(missing).is_err());
}

#[tokio::test]
async fn secret_put_uses_policy_endpoint_without_touching_the_secret() {
    let server = MockServer::start().await;
    let secret = Uuid::new_v4();
    let (user, machine_account) = (Uuid::new_v4(), Uuid::new_v4());
    let client = client_with_org_key(&server, Uuid::new_v4());

    Mock::given(method("PUT"))
        .and(path(format!("/secrets/{secret}/access-policies")))
        .and(body_json(json!({
            "userAccessPolicyRequests": [{ "granteeId": user, "read": true, "write": true }],
            "groupAccessPolicyRequests": [],
            "serviceAccountAccessPolicyRequests": [
                { "granteeId": machine_account, "read": true, "write": false }
            ],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "userAccessPolicies": [{ "organizationUserId": user, "read": true, "write": true }],
            "groupAccessPolicies": [],
            "serviceAccountAccessPolicies": [
                { "serviceAccountId": machine_account, "read": true, "write": false }
            ],
        })))
        .expect(1)
        .mount(&server)
        .await;

    let res = client
        .access_policies()
        .put(&AccessPoliciesPutRequest {
            target_type: AccessPolicyTargetType::Secret,
            target_id: secret,
            policies: AccessPolicies {
                users: vec![entry(user, true, true)],
                groups: vec![],
                machine_accounts: vec![entry(machine_account, true, false)],
            },
        })
        .await
        .unwrap();

    assert_eq!(
        res,
        AccessPolicies {
            users: vec![entry(user, true, true)],
            groups: vec![],
            machine_accounts: vec![entry(machine_account, true, false)],
        }
    );
    // Only the policy PUT: the secret itself is never read or written.
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn secret_put_sends_empty_lists_to_clear_them() {
    let server = MockServer::start().await;
    let secret = Uuid::new_v4();
    let client = client_with_org_key(&server, Uuid::new_v4());

    Mock::given(method("PUT"))
        .and(path(format!("/secrets/{secret}/access-policies")))
        .and(body_json(json!({
            "userAccessPolicyRequests": [],
            "groupAccessPolicyRequests": [],
            "serviceAccountAccessPolicyRequests": [],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    let res = client
        .access_policies()
        .put(&AccessPoliciesPutRequest {
            target_type: AccessPolicyTargetType::Secret,
            target_id: secret,
            policies: AccessPolicies::default(),
        })
        .await
        .unwrap();
    assert_eq!(res, AccessPolicies::default());
}

#[tokio::test]
async fn potential_grantees_decrypt_machine_account_names() {
    let server = MockServer::start().await;
    let org = Uuid::new_v4();
    let client = client_with_org_key(&server, org);

    Mock::given(method("GET"))
        .and(path(format!(
            "/organizations/{org}/access-policies/service-accounts/potential-grantees"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{
                "id": Uuid::new_v4(),
                "type": "serviceAccount",
                "name": encrypt(&client, org, "ci"),
            }]
        })))
        .mount(&server)
        .await;

    let res = client
        .access_policies()
        .potential_grantees(&PotentialGranteesRequest {
            organization_id: org,
            grantee_type: PotentialGranteeType::MachineAccounts,
        })
        .await
        .unwrap();
    assert_eq!(res.data[0].name.as_deref(), Some("ci"));
    assert_eq!(res.data[0].r#type, "serviceAccount");
}

#[tokio::test]
async fn get_and_put_return_not_found() {
    let server = MockServer::start().await;
    let client = client_with_org_key(&server, Uuid::new_v4());
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    for target_type in [
        AccessPolicyTargetType::Project,
        AccessPolicyTargetType::MachineAccount,
        AccessPolicyTargetType::Secret,
    ] {
        let target_id = Uuid::new_v4();
        let err = client
            .access_policies()
            .get(&AccessPoliciesGetRequest {
                target_type,
                target_id,
            })
            .await
            .unwrap_err();
        assert!(err.is_not_found(), "get {target_type:?}");

        let err = client
            .access_policies()
            .put(&AccessPoliciesPutRequest {
                target_type,
                target_id,
                policies: AccessPolicies::default(),
            })
            .await
            .unwrap_err();
        assert!(err.is_not_found(), "put {target_type:?}");
    }
}
