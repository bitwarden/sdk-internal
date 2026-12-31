//! Shared wiremock fixtures for the Entra tests.

use chrono::{DateTime, Utc};
use uuid::Uuid;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

use super::EntraIntegration;
use crate::{integrations::RotateContext, resolver::ResolvedCredentials};

pub(super) fn make_creds(tenant: &str, client_id: &str, secret: &str) -> ResolvedCredentials {
    let mut creds = ResolvedCredentials::new();
    creds.insert("TENANT_ID".to_string(), tenant.to_string());
    creds.insert("CLIENT_ID".to_string(), client_id.to_string());
    creds.insert("CLIENT_SECRET".to_string(), secret.to_string());
    creds
}

pub(super) fn make_ctx(
    creds: ResolvedCredentials,
    identity: &str,
    new_password: &str,
) -> RotateContext {
    RotateContext::new(
        Uuid::nil(),
        identity.to_string(),
        new_password.to_string(),
        creds,
        Utc::now(),
    )
}

pub(super) fn make_ctx_started_at(
    creds: ResolvedCredentials,
    identity: &str,
    new_password: &str,
    rotation_started_at: DateTime<Utc>,
) -> RotateContext {
    RotateContext::new(
        Uuid::nil(),
        identity.to_string(),
        new_password.to_string(),
        creds,
        rotation_started_at,
    )
}

pub(super) async fn mount_token_ok(server: &MockServer, tenant: &str, bearer: &str) {
    Mock::given(method("POST"))
        .and(path(format!("/{tenant}/oauth2/v2.0/token")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "access_token": bearer }))
                .insert_header("content-type", "application/json"),
        )
        .mount(server)
        .await;
}

/// Mount a persistent `GET` returning `lastPasswordChangeDateTime`, or null when `None`.
pub(super) async fn mount_last_change(
    server: &MockServer,
    identity: &str,
    at: Option<DateTime<Utc>>,
) {
    Mock::given(method("GET"))
        .and(path(format!("/v1.0/users/{identity}")))
        .respond_with(last_change_response(at))
        .mount(server)
        .await;
}

pub(super) fn last_change_response(at: Option<DateTime<Utc>>) -> ResponseTemplate {
    let body = match at {
        Some(at) => serde_json::json!({ "lastPasswordChangeDateTime": at.to_rfc3339() }),
        None => serde_json::json!({ "lastPasswordChangeDateTime": null }),
    };
    ResponseTemplate::new(200)
        .set_body_json(body)
        .insert_header("content-type", "application/json")
}

pub(super) fn integration(
    login: &MockServer,
    graph: &MockServer,
    verify_probe: bool,
) -> EntraIntegration {
    EntraIntegration::new_with_bases(verify_probe, login.uri(), graph.uri())
}
