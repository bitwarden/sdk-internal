use bitwarden_pam::RotationFailureCode;
use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::Deserialize;
use url::Url;

use super::{EntraCredentials, EntraIntegration, GRAPH_SCOPE};
use crate::{
    error::{Retry, SafeDetail},
    integrations::{IntegrationError, TargetEffect},
};

impl EntraIntegration {
    /// Token endpoint URL for `tenant_id`, built from `login_base`.
    pub(super) fn token_url(&self, tenant_id: &str) -> Result<Url, IntegrationError> {
        let invalid = || {
            IntegrationError::new(
                Retry::Permanent,
                TargetEffect::NotApplied,
                RotationFailureCode::TargetUnreachable,
                SafeDetail::from_kind("InvalidLoginBase"),
            )
        };
        let mut token_url = Url::parse(&self.login_base).map_err(|e| invalid().with_source(e))?;
        {
            // `path_segments_mut` fails with `()`, so there is no cause to keep.
            let mut segments = token_url.path_segments_mut().map_err(|()| invalid())?;
            segments.push(tenant_id);
            segments.push("oauth2");
            segments.push("v2.0");
            segments.push("token");
        }
        Ok(token_url)
    }

    /// Fetch a Graph bearer token by client-credentials grant. The client secret goes only into the
    /// form body.
    pub(super) async fn graph_token(
        &self,
        creds: &EntraCredentials<'_>,
    ) -> Result<String, IntegrationError> {
        let token_url = self.token_url(creds.tenant_id)?;

        let form = [
            ("grant_type", "client_credentials"),
            ("scope", GRAPH_SCOPE),
            ("client_id", creds.client_id),
            ("client_secret", creds.client_secret),
        ];

        let response = self
            .http
            .post(token_url.as_str())
            .form(&form)
            .send()
            .await
            .map_err(|e| network_error_before_send(e, TargetEffect::NotApplied))?;

        let status = response.status();
        let status_u16 = status.as_u16();

        if status.is_success() {
            let body: TokenResponse = response.json().await.map_err(|e| {
                IntegrationError::new(
                    Retry::Permanent,
                    TargetEffect::NotApplied,
                    RotationFailureCode::TargetRejected,
                    SafeDetail::from_http_status_and_graph_code(status_u16, None),
                )
                .with_source(e)
            })?;
            return Ok(body.access_token);
        }

        if status_u16 == 400 || status_u16 == 401 {
            Err(IntegrationError::new(
                Retry::Permanent,
                TargetEffect::NotApplied,
                RotationFailureCode::TargetRejected,
                SafeDetail::from_http_status_and_graph_code(status_u16, None),
            ))
        } else {
            Err(IntegrationError::new(
                Retry::Transient,
                TargetEffect::NotApplied,
                RotationFailureCode::TargetUnreachable,
                SafeDetail::from_http_status_and_graph_code(status_u16, None),
            ))
        }
    }

    /// Build a Graph user URL with `identity` as one opaque path segment. `push` encodes slashes
    /// and percent sequences, so attacker-influenced input cannot inject a path.
    pub(super) fn graph_user_url(
        &self,
        identity: &str,
        extra_segments: &[&str],
    ) -> Result<Url, IntegrationError> {
        let invalid = || {
            IntegrationError::new(
                Retry::Permanent,
                TargetEffect::NotApplied,
                RotationFailureCode::TargetUnreachable,
                SafeDetail::from_kind("InvalidGraphBase"),
            )
        };
        let mut url = Url::parse(&self.graph_base).map_err(|e| invalid().with_source(e))?;
        {
            // `path_segments_mut` fails with `()`, so there is no cause to keep.
            let mut segs = url.path_segments_mut().map_err(|()| invalid())?;
            segs.push("v1.0");
            segs.push("users");
            segs.push(identity);
            for &seg in extra_segments {
                segs.push(seg);
            }
        }
        Ok(url)
    }

    /// Read `lastPasswordChangeDateTime` for `identity`. A read changes nothing, so errors carry
    /// `NotApplied`; `verify` overrides that, since its rotation already applied.
    pub(super) async fn read_last_password_change(
        &self,
        identity: &str,
        bearer: &str,
    ) -> Result<Option<DateTime<Utc>>, IntegrationError> {
        let mut url = self.graph_user_url(identity, &[])?;
        url.set_query(Some("$select=lastPasswordChangeDateTime"));

        let response = self
            .http
            .get(url.as_str())
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|e| {
                IntegrationError::new(
                    Retry::Transient,
                    TargetEffect::NotApplied,
                    RotationFailureCode::TargetUnreachable,
                    SafeDetail::from_kind("NetworkError"),
                )
                .with_source(e)
            })?;

        let response_status = response.status();
        let status_u16 = response_status.as_u16();
        if !response_status.is_success() {
            let graph_code = read_graph_error_code(response).await;
            return Err(IntegrationError::new(
                retry_for_status(response_status),
                TargetEffect::NotApplied,
                RotationFailureCode::TargetUnreachable,
                SafeDetail::from_http_status_and_graph_code(status_u16, graph_code.as_deref()),
            ));
        }

        let user: UserResource = response.json().await.map_err(|e| {
            IntegrationError::new(
                Retry::Permanent,
                TargetEffect::NotApplied,
                RotationFailureCode::VerificationFailed,
                SafeDetail::from_http_status_and_graph_code(status_u16, None),
            )
            .with_source(e)
        })?;
        Ok(user.last_password_change_date_time)
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserResource {
    last_password_change_date_time: Option<DateTime<Utc>>,
}

/// Graph error envelope. `error.message` is never read, since it can echo user-supplied content.
#[derive(Deserialize, Default)]
struct GraphError {
    #[serde(default)]
    error: GraphErrorInner,
}

#[derive(Deserialize, Default)]
struct GraphErrorInner {
    #[serde(default)]
    code: Option<String>,
}

/// Whether a failed response is worth retrying: throttling and server errors are, the rest are not.
pub(super) fn retry_for_status(status: StatusCode) -> Retry {
    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        Retry::Transient
    } else {
        Retry::Permanent
    }
}

/// Maps a send error for a request with no credential effect; always Transient.
pub(super) fn network_error_before_send(
    e: reqwest::Error,
    effect: TargetEffect,
) -> IntegrationError {
    IntegrationError::new(
        Retry::Transient,
        effect,
        RotationFailureCode::TargetUnreachable,
        if e.is_timeout() {
            SafeDetail::from_kind("ConnectTimeout")
        } else if e.is_connect() {
            SafeDetail::from_kind("ConnectError")
        } else {
            SafeDetail::from_kind("NetworkError")
        },
    )
    .with_source(e)
}

/// Maps a send error for a mutation. A connect error stays `Transient` with `pre_send_effect`;
/// anything else is `Unknown`, since the mutation may have reached Graph.
pub(super) fn network_error_after_send(
    e: reqwest::Error,
    pre_send_effect: TargetEffect,
) -> IntegrationError {
    if e.is_connect() {
        IntegrationError::new(
            Retry::Transient,
            pre_send_effect,
            RotationFailureCode::TargetUnreachable,
            SafeDetail::from_kind("ConnectError"),
        )
        .with_source(e)
    } else {
        IntegrationError::new(
            Retry::Permanent,
            TargetEffect::Unknown,
            RotationFailureCode::TargetUnreachable,
            if e.is_timeout() {
                SafeDetail::from_kind("ResponseTimeout")
            } else {
                SafeDetail::from_kind("NetworkError")
            },
        )
        .with_source(e)
    }
}

/// Read Graph's `error.code` from an error body. A code that fails `^[A-Za-z0-9_]{1,64}$` counts
/// as absent, to prevent log injection from attacker-influenced responses.
pub(super) async fn read_graph_error_code(response: reqwest::Response) -> Option<String> {
    let body = response.bytes().await.ok()?;
    let parsed: GraphError = serde_json::from_slice(&body).ok()?;
    parsed
        .error
        .code
        .filter(|code| is_safe_graph_error_code(code))
}

/// Matches `^[A-Za-z0-9_]{1,64}$`.
fn is_safe_graph_error_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 64
        && code.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_string_contains, method, path},
    };

    use super::{
        super::{DEFAULT_GRAPH_BASE, DEFAULT_LOGIN_BASE, test_support::*},
        *,
    };
    use crate::integrations::Integration;

    fn graph_user_url_for(identity: &str) -> Result<Url, IntegrationError> {
        EntraIntegration::new_with_bases(
            false,
            DEFAULT_LOGIN_BASE.to_owned(),
            DEFAULT_GRAPH_BASE.to_owned(),
        )
        .graph_user_url(identity, &[])
    }

    #[tokio::test]
    async fn token_fetch_sends_correct_form_fields() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "my-tenant";

        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(body_string_contains("grant_type=client_credentials"))
            .and(body_string_contains(
                "scope=https%3A%2F%2Fgraph.microsoft.com%2F.default",
            ))
            .and(body_string_contains("client_id=test-client"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "access_token": "tok" }))
                    .insert_header("content-type", "application/json"),
            )
            .mount(&login)
            .await;

        Mock::given(method("PATCH"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "test-client", "test-secret");
        let ctx = make_ctx(creds, "user@example.com", "NewPass123!");
        let integ = integration(&login, &graph, false);
        integ.rotate(&ctx).await.unwrap();
    }

    #[test]
    fn hostile_identity_slash_encoded() {
        let url = graph_user_url_for("a/b").unwrap();
        let path = url.path();
        assert!(
            path.contains("a%2Fb") || path.contains("a%2fb"),
            "slash must be percent-encoded: {path}"
        );
        assert!(
            !path.ends_with("/b"),
            "raw slash must not split path: {path}"
        );
    }

    #[test]
    fn hostile_identity_dotdot_does_not_traverse() {
        let url = graph_user_url_for("..").unwrap();
        assert!(
            !url.as_str().contains("/../"),
            "dotdot must not appear as a path traversal: {url}"
        );
    }

    #[test]
    fn hostile_identity_query_char_encoded() {
        let url = graph_user_url_for("x?$filter=1").unwrap();
        let path = url.path();
        assert!(
            path.contains("x%3F") || path.contains("x%3f"),
            "query char must be encoded in path segment: {path}"
        );
        assert!(
            url.query().map(|q| !q.contains("$filter")).unwrap_or(true),
            "injected query must not appear in URL query: {url}"
        );
    }

    #[test]
    fn hostile_identity_percent_encoded_dotdot_not_decoded() {
        let url = graph_user_url_for("%2e%2e").unwrap();
        assert!(
            !url.as_str().contains("/../"),
            "percent-encoded dotdot must not resolve to traversal: {url}"
        );
    }

    #[tokio::test]
    async fn detail_contains_status_and_graph_code_not_message() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        let sensitive_message = "super-secret-account-name-that-must-not-leak";
        Mock::given(method("PATCH"))
            .and(path("/v1.0/users/some-user"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "error": {
                    "code": "Request_ResourceNotFound",
                    "message": sensitive_message
                }
            })))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "some-user", "P@ss1");
        let integ = integration(&login, &graph, false);
        let err = integ.rotate(&ctx).await.unwrap_err();

        let detail = err.detail.as_str();
        assert!(
            detail.contains("404"),
            "detail must contain status code: {detail}"
        );
        assert!(
            detail.contains("Request_ResourceNotFound"),
            "detail must contain graph error code: {detail}"
        );
        assert!(
            !detail.contains(sensitive_message),
            "error.message must not appear in detail: {detail}"
        );
    }

    #[tokio::test]
    async fn hostile_graph_error_code_is_omitted_from_detail() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        let hostile_code = "Inject\r\nEvil: value\x00\x01".repeat(5); // >64 chars with control chars
        Mock::given(method("PATCH"))
            .and(path("/v1.0/users/some-user"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "error": {
                    "code": hostile_code,
                    "message": "some message"
                }
            })))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "some-user", "P@ss1");
        let integ = integration(&login, &graph, false);
        let err = integ.rotate(&ctx).await.unwrap_err();

        let detail = err.detail.as_str();
        assert!(
            detail.contains("404"),
            "detail must contain status code: {detail}"
        );
        assert!(
            !detail.contains("Inject"),
            "hostile graph error.code must not appear in detail: {detail}"
        );
    }

    #[test]
    fn valid_graph_error_code_passes_validation() {
        assert!(super::is_safe_graph_error_code("Request_ResourceNotFound"));
        assert!(super::is_safe_graph_error_code("A"));
        assert!(super::is_safe_graph_error_code(&"x".repeat(64)));
    }

    #[test]
    fn invalid_graph_error_codes_are_rejected() {
        assert!(!super::is_safe_graph_error_code(&"x".repeat(65)));
        assert!(!super::is_safe_graph_error_code(""));
        assert!(!super::is_safe_graph_error_code("Code\nInjection"));
        assert!(!super::is_safe_graph_error_code("Bad:Code"));
        assert!(!super::is_safe_graph_error_code("Code\x00bad"));
        assert!(!super::is_safe_graph_error_code("Bad Code"));
    }
}
