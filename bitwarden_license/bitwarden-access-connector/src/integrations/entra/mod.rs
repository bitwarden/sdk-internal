//! Microsoft Entra ID (Azure AD) integration.
//!
//! Passwords rotate by administrative reset through Microsoft Graph, so the connector never holds
//! the current credential. The Graph token, client secret and new password are never logged.

mod graph;
mod probe;
#[cfg(test)]
mod test_support;

use std::time::Duration;

use async_trait::async_trait;
use bitwarden_pam::RotationFailureCode;
use bitwarden_sensitive_value::ExposeSensitive as _;
use reqwest::{Client, StatusCode};

use self::{
    graph::{
        network_error_after_send, network_error_before_send, read_graph_error_code,
        retry_for_status,
    },
    probe::ProbeOutcome,
};
use super::{Integration, IntegrationError, PasswordChangeBaseline, RotateContext, TargetEffect};
use crate::error::{Retry, SafeDetail};

const DEFAULT_LOGIN_BASE: &str = "https://login.microsoftonline.com";

const DEFAULT_GRAPH_BASE: &str = "https://graph.microsoft.com";

const GRAPH_SCOPE: &str = "https://graph.microsoft.com/.default";

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Clock-slack tolerance for the `lastPasswordChangeDateTime` freshness check. It applies only
/// when there is no baseline from before the reset (the property was null or absent then).
const VERIFY_CLOCK_SLACK: chrono::Duration = chrono::Duration::seconds(300);

/// All timings that shape `verify`.
#[derive(Debug, Clone, Copy)]
struct VerifyTimings {
    /// How long to poll the directory for a fresh `lastPasswordChangeDateTime`.
    max_wait: Duration,
    /// Interval between directory polls.
    poll_interval: Duration,
    /// How long the probe retries a wrong-password answer, from the first attempt. Zero means a
    /// single attempt.
    probe_grace: Duration,
    /// Wait between probe retries.
    probe_retry_interval: Duration,
}

impl VerifyTimings {
    /// Entra can reject a just-reset password for a few minutes (the slowest success seen took
    /// about 2m51s), so the probe grace is five minutes. With a 60 second retry interval, at most
    /// six sign-ins fit in it.
    const PRODUCTION: Self = Self {
        max_wait: Duration::from_secs(60),
        poll_interval: Duration::from_secs(5),
        probe_grace: Duration::from_secs(300),
        probe_retry_interval: Duration::from_secs(60),
    };

    /// A single probe attempt and a single poll.
    #[cfg(test)]
    const ZERO: Self = Self {
        max_wait: Duration::ZERO,
        poll_interval: Duration::ZERO,
        probe_grace: Duration::ZERO,
        probe_retry_interval: Duration::ZERO,
    };
}

/// Microsoft Entra ID integration driver. Each operation fetches a fresh token; secrets never live
/// in `self`.
pub(crate) struct EntraIntegration {
    http: Client,
    /// Whether `verify` tries an ROPC sign-in first. Off by default: MFA or Conditional Access
    /// blocks ROPC in most tenants.
    verify_probe: bool,
    login_base: String,
    graph_base: String,
    timings: VerifyTimings,
}

impl EntraIntegration {
    /// Build a new `EntraIntegration` using the production Microsoft endpoints.
    pub(crate) fn new(verify_probe: bool) -> Self {
        // Do not follow redirects: a cross-host redirect could leak the bearer token.
        let http = bitwarden_api_base::new_http_client_builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("Entra HTTP client build should not fail");
        Self {
            http,
            verify_probe,
            login_base: DEFAULT_LOGIN_BASE.to_owned(),
            graph_base: DEFAULT_GRAPH_BASE.to_owned(),
            timings: VerifyTimings::PRODUCTION,
        }
    }

    /// Test constructor pointing at wiremock servers, with `verify` polling and probe retries
    /// disabled.
    #[cfg(test)]
    fn new_with_bases(verify_probe: bool, login_base: String, graph_base: String) -> Self {
        Self::new_with_bases_and_timings(verify_probe, login_base, graph_base, VerifyTimings::ZERO)
    }

    /// Like `new_with_bases`, with explicit `verify` timings.
    #[cfg(test)]
    fn new_with_bases_and_timings(
        verify_probe: bool,
        login_base: String,
        graph_base: String,
        timings: VerifyTimings,
    ) -> Self {
        // The throwaway client installs the crypto provider (idempotent); the real one allows http:// for wiremock.
        let _ = bitwarden_api_base::new_http_client_builder()
            .build()
            .expect("provider install client");
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .build()
            .expect("test HTTP client build should not fail");
        Self {
            http,
            verify_probe,
            login_base,
            graph_base,
            timings,
        }
    }
}

impl std::fmt::Debug for EntraIntegration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntraIntegration")
            .field("verify_probe", &self.verify_probe)
            .field("timings", &self.timings)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Integration for EntraIntegration {
    /// Read `lastPasswordChangeDateTime` as a best-effort baseline for `verify` (once per
    /// context; a failed read is logged and ignored), then reset the password with
    /// `PATCH /v1.0/users/{identity}` and a `passwordProfile` body. For the reset, 429 is
    /// `NotApplied`, 5xx is `Unknown`, and other rejections are permanent.
    async fn rotate(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        let creds = EntraCredentials::from_ctx(ctx)?;
        let bearer = self.graph_token(&creds).await?;

        // Only the first call reads it: after an applied reset, a retry would read our own change.
        if ctx.password_changed_before_rotate.get().is_none() {
            let baseline = match self
                .read_last_password_change(&ctx.account_identity, &bearer)
                .await
            {
                Ok(Some(changed_at)) => PasswordChangeBaseline::Known(changed_at),
                Ok(None) => PasswordChangeBaseline::Unavailable,
                Err(e) => {
                    // `Display` carries only retry, effect, code and detail, never the identity.
                    tracing::warn!(error = %e, "Entra baseline read failed; verify will use the clock allowance");
                    PasswordChangeBaseline::Unavailable
                }
            };
            // The `get().is_none()` guard above means this can't fail: `rotate` calls don't run
            // concurrently on one context.
            let set = ctx.password_changed_before_rotate.set(baseline);
            debug_assert!(set.is_ok(), "baseline was set concurrently");
        }

        let url = self.graph_user_url(&ctx.account_identity, &[])?;

        // The new password is sent in the JSON body; it is never logged.
        let patch_body = serde_json::json!({
            "passwordProfile": {
                "password": ctx.new_password.as_str(),
                "forceChangePasswordNextSignIn": false
            }
        });

        let response = self
            .http
            .patch(url.as_str())
            .bearer_auth(&bearer)
            .json(&patch_body)
            .send()
            .await
            .map_err(|e| network_error_after_send(e, TargetEffect::NotApplied))?;

        let status = response.status();
        let status_u16 = status.as_u16();

        if status.is_success() {
            return Ok(());
        }

        let graph_code = read_graph_error_code(response).await;
        let graph_code_ref = graph_code.as_deref();

        let (retry, effect, code) = match status {
            // Throttled before processing.
            StatusCode::TOO_MANY_REQUESTS => (
                Retry::Transient,
                TargetEffect::NotApplied,
                RotationFailureCode::TargetUnreachable,
            ),
            // A gateway or server error can arrive after Graph applied the reset, so the effect
            // is unknown (like a post-send timeout).
            s if s.is_server_error() => (
                Retry::Transient,
                TargetEffect::Unknown,
                RotationFailureCode::TargetUnreachable,
            ),
            // 400 policy rejections, 401/403/404 and the rest.
            _ => (
                Retry::Permanent,
                TargetEffect::NotApplied,
                RotationFailureCode::TargetRejected,
            ),
        };
        Err(IntegrationError::new(
            retry,
            effect,
            code,
            SafeDetail::from_http_status_and_graph_code(status_u16, graph_code_ref),
        ))
    }

    /// Verify with the optional ROPC probe first, then poll up to `max_wait` for a fresh
    /// `lastPasswordChangeDateTime`. The probe retries a wrong-password answer for the grace
    /// period, because Entra can reject a just-reset password for a few minutes, and an
    /// inconclusive answer falls through to the poll. The poll accepts a value strictly later
    /// than the baseline read before the reset, or, if `rotate` couldn't read one, a value no
    /// older than the rotation start minus a clock allowance. Errors carry `Applied`.
    async fn verify(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        let creds = EntraCredentials::from_ctx(ctx)?;
        let bearer = self.graph_token(&creds).await.map_err(|mut e| {
            // The rotation already applied.
            e.effect = TargetEffect::Applied;
            e
        })?;

        if self.verify_probe {
            let summary = self
                .ropc_probe(&creds, &ctx.account_identity, ctx.new_password.as_str())
                .await;

            match summary.last_attempt.outcome {
                ProbeOutcome::Verified => return Ok(()),
                ProbeOutcome::WrongPassword => {
                    return Err(IntegrationError::new(
                        Retry::Permanent,
                        TargetEffect::Applied,
                        RotationFailureCode::VerificationFailed,
                        SafeDetail::from_kind("RopcWrongPassword"),
                    ));
                }
                ProbeOutcome::Inconclusive => {
                    // Fall through to the directory poll.
                }
            }
        }

        // Directory poll: tolerates Graph eventual-consistency lag.
        let baseline = match ctx.password_changed_before_rotate.get() {
            Some(PasswordChangeBaseline::Known(changed_at)) => Some(*changed_at),
            Some(PasswordChangeBaseline::Unavailable) | None => None,
        };
        let started = tokio::time::Instant::now();
        let deadline = started + self.timings.max_wait;
        let check = if baseline.is_some() {
            "baseline"
        } else {
            "clock_allowance"
        };
        let mut polls: u32 = 0;

        loop {
            let changed_at = self
                .read_last_password_change(&ctx.account_identity, &bearer)
                .await
                .map_err(|mut e| {
                    // The rotation already applied.
                    e.effect = TargetEffect::Applied;
                    e
                })?;
            polls += 1;

            let is_fresh = match (changed_at, baseline) {
                (Some(changed_at), Some(baseline)) => changed_at > baseline,
                (Some(changed_at), None) => {
                    changed_at >= ctx.rotation_started_at - VERIFY_CLOCK_SLACK
                }
                (None, _) => false,
            };

            if is_fresh {
                tracing::info!(
                    outcome = "fresh",
                    check,
                    polls,
                    elapsed_ms = started.elapsed().as_millis(),
                    "Entra verify timestamp check finished"
                );
                return Ok(());
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                tracing::info!(
                    outcome = "stale",
                    check,
                    polls,
                    elapsed_ms = started.elapsed().as_millis(),
                    "Entra verify timestamp check finished"
                );
                // Budget exhausted; a zero max_wait means a single check.
                return Err(IntegrationError::new(
                    Retry::Permanent,
                    TargetEffect::Applied,
                    RotationFailureCode::VerificationFailed,
                    SafeDetail::from_kind("StalePasswordChangeTimestamp"),
                ));
            }
            let remaining = deadline - now;
            let sleep_for = self.timings.poll_interval.min(remaining);
            tracing::debug!(
                polls,
                changed_at = ?changed_at,
                baseline = ?baseline,
                retry_in_ms = sleep_for.as_millis(),
                "Entra lastPasswordChangeDateTime not updated yet; polling again"
            );
            tokio::time::sleep(sleep_for).await;
        }
    }

    /// Revoke sign-in sessions with `POST /v1.0/users/{identity}/revokeSignInSessions`. Errors
    /// carry `NotApplied`, since termination never changes the credential.
    async fn terminate_sessions(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        let creds = EntraCredentials::from_ctx(ctx)?;
        let bearer = self.graph_token(&creds).await?;

        let url = self.graph_user_url(&ctx.account_identity, &["revokeSignInSessions"])?;

        let response = self
            .http
            .post(url.as_str())
            .bearer_auth(&bearer)
            .header("Content-Length", "0")
            .send()
            .await
            .map_err(|e| network_error_before_send(e, TargetEffect::NotApplied))?;

        let status = response.status();
        let status_u16 = status.as_u16();

        if status.is_success() {
            return Ok(());
        }

        let graph_code = read_graph_error_code(response).await;
        let detail = SafeDetail::from_http_status_and_graph_code(status_u16, graph_code.as_deref());

        let retry = retry_for_status(status);
        let code = match retry {
            Retry::Transient => RotationFailureCode::TargetUnreachable,
            Retry::Permanent => RotationFailureCode::TargetRejected,
        };
        Err(IntegrationError::new(
            retry,
            TargetEffect::NotApplied,
            code,
            detail,
        ))
    }
}

/// The app-registration credentials every Graph call needs, borrowed from the resolved credentials.
struct EntraCredentials<'a> {
    tenant_id: &'a str,
    client_id: &'a str,
    client_secret: &'a str,
}

impl<'a> EntraCredentials<'a> {
    fn from_ctx(ctx: &'a RotateContext) -> Result<Self, IntegrationError> {
        Ok(Self {
            tenant_id: get_cred(&ctx.creds, "TENANT_ID")?,
            client_id: get_cred(&ctx.creds, "CLIENT_ID")?,
            client_secret: get_cred(&ctx.creds, "CLIENT_SECRET")?,
        })
    }
}

/// Look up a required credential suffix, or fail with `credentials_unresolved` naming only the
/// suffix.
fn get_cred<'a>(
    creds: &'a crate::resolver::ResolvedCredentials,
    suffix: &'static str,
) -> Result<&'a str, IntegrationError> {
    creds
        .get(suffix)
        .map(|s| s.expose().as_ref() as &str)
        .ok_or_else(|| {
            IntegrationError::new(
                Retry::Permanent,
                TargetEffect::NotApplied,
                RotationFailureCode::CredentialsUnresolved,
                SafeDetail::from_kind(suffix),
            )
        })
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Utc};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_string_contains, method, path, query_param},
    };

    use super::{test_support::*, *};
    use crate::{error::Retry, integrations::TargetEffect, resolver::ResolvedCredentials};

    #[tokio::test]
    async fn rotate_patch_body_and_success() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "bearer-tok").await;

        Mock::given(method("PATCH"))
            .and(path("/v1.0/users/user@example.com"))
            .and(body_string_contains("passwordProfile"))
            .and(body_string_contains("forceChangePasswordNextSignIn"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "Rotated@Pass1");
        let integ = integration(&login, &graph, false);
        assert!(integ.rotate(&ctx).await.is_ok());
    }

    #[tokio::test]
    async fn rotate_200_is_success() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "bearer-tok").await;

        Mock::given(method("PATCH"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "NewPass1");
        let integ = integration(&login, &graph, false);
        assert!(integ.rotate(&ctx).await.is_ok());
    }

    #[tokio::test]
    async fn rotate_404_gives_fatal_not_applied_target_rejected() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        Mock::given(method("PATCH"))
            .and(path("/v1.0/users/missing-user"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "error": {
                    "code": "Request_ResourceNotFound",
                    "message": "Resource does not exist"
                }
            })))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "missing-user", "P@ss1");
        let integ = integration(&login, &graph, false);
        let err = integ.rotate(&ctx).await.unwrap_err();
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.code, RotationFailureCode::TargetRejected);
    }

    #[tokio::test]
    async fn rotate_403_gives_fatal_not_applied_target_rejected() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        Mock::given(method("PATCH"))
            .and(path("/v1.0/users/some-user"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "some-user", "P@ss1");
        let integ = integration(&login, &graph, false);
        let err = integ.rotate(&ctx).await.unwrap_err();
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.code, RotationFailureCode::TargetRejected);
    }

    #[tokio::test]
    async fn rotate_429_gives_transient_not_applied() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        Mock::given(method("PATCH"))
            .and(path("/v1.0/users/some-user"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "some-user", "P@ss1");
        let integ = integration(&login, &graph, false);
        let err = integ.rotate(&ctx).await.unwrap_err();
        assert_eq!(err.retry, Retry::Transient);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.code, RotationFailureCode::TargetUnreachable);
    }

    #[tokio::test]
    async fn rotate_400_gives_fatal_not_applied_target_rejected() {
        let err = rotate_with_patch_status(400).await;
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.code, RotationFailureCode::TargetRejected);
    }

    #[tokio::test]
    async fn rotate_5xx_gives_transient_unknown() {
        for status in [500, 502, 503, 504] {
            let err = rotate_with_patch_status(status).await;
            assert_eq!(err.retry, Retry::Transient, "status {status}");
            assert_eq!(err.effect, TargetEffect::Unknown, "status {status}");
            assert_eq!(
                err.code,
                RotationFailureCode::TargetUnreachable,
                "status {status}"
            );
        }
    }

    async fn rotate_with_patch_status(status: u16) -> IntegrationError {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        Mock::given(method("PATCH"))
            .and(path("/v1.0/users/some-user"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "some-user", "P@ss1");
        let integ = integration(&login, &graph, false);
        integ.rotate(&ctx).await.unwrap_err()
    }

    #[tokio::test]
    async fn verify_accepts_fresh_last_password_change() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        let now = Utc::now();
        let changed_at = (now + chrono::Duration::seconds(10)).to_rfc3339();

        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .and(query_param("$select", "lastPasswordChangeDateTime"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "lastPasswordChangeDateTime": changed_at
                    }))
                    .insert_header("content-type", "application/json"),
            )
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx_started_at(creds, "user@example.com", "P@ss1", now);
        let integ = integration(&login, &graph, false);
        assert!(integ.verify(&ctx).await.is_ok());
    }

    #[tokio::test]
    async fn verify_rejects_stale_last_password_change() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        let now = Utc::now();
        let stale_at = (now - chrono::Duration::minutes(10)).to_rfc3339();

        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "lastPasswordChangeDateTime": stale_at
                    }))
                    .insert_header("content-type", "application/json"),
            )
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx_started_at(creds, "user@example.com", "P@ss1", now);
        let integ = integration(&login, &graph, false);
        let err = integ.verify(&ctx).await.unwrap_err();
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::Applied);
        assert_eq!(err.code, RotationFailureCode::VerificationFailed);
    }

    #[tokio::test]
    async fn verify_rejects_missing_last_password_change() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({}))
                    .insert_header("content-type", "application/json"),
            )
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, false);
        let err = integ.verify(&ctx).await.unwrap_err();
        assert_eq!(err.effect, TargetEffect::Applied);
        assert_eq!(err.code, RotationFailureCode::VerificationFailed);
    }

    #[tokio::test]
    async fn verify_probe_aadsts50076_counts_as_verified() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        // Mounted first: wiremock matches it before the client_credentials mock.
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(body_string_contains("grant_type=password"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({
                        "error": "interaction_required",
                        "error_description": "AADSTS50076: Due to a configuration change made by your administrator, or because you moved to a new location, you must use multi-factor authentication to access this resource."
                    }))
                    .insert_header("content-type", "application/json"),
            )
            .mount(&login)
            .await;

        mount_token_ok(&login, tenant, "graph-tok").await;

        // A stale directory timestamp, which would fail without the probe.
        let stale_at = (Utc::now() - chrono::Duration::minutes(10)).to_rfc3339();
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "lastPasswordChangeDateTime": stale_at
                    }))
                    .insert_header("content-type", "application/json"),
            )
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, true);
        assert!(integ.verify(&ctx).await.is_ok());
    }

    #[tokio::test]
    async fn verify_probe_aadsts50126_gives_verification_failed() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        // Mounted first: wiremock matches it before the client_credentials mock.
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(body_string_contains("grant_type=password"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "AADSTS50126: Invalid username or password or Invalid on-premise username or password."
                    }))
                    .insert_header("content-type", "application/json"),
            )
            .mount(&login)
            .await;

        mount_token_ok(&login, tenant, "graph-tok").await;

        // A fresh directory timestamp, which the probe's rejection overrides.
        let now = Utc::now();
        let fresh_at = (now + chrono::Duration::seconds(1)).to_rfc3339();
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "lastPasswordChangeDateTime": fresh_at
                    }))
                    .insert_header("content-type", "application/json"),
            )
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx_started_at(creds, "user@example.com", "P@ss1", now);
        let integ = integration(&login, &graph, true);
        let err = integ.verify(&ctx).await.unwrap_err();
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::Applied);
        assert_eq!(err.code, RotationFailureCode::VerificationFailed);
    }

    #[tokio::test]
    async fn terminate_sessions_success_204() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        Mock::given(method("POST"))
            .and(path("/v1.0/users/user@example.com/revokeSignInSessions"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, false);
        assert!(integ.terminate_sessions(&ctx).await.is_ok());
    }

    #[tokio::test]
    async fn terminate_sessions_success_200() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        Mock::given(method("POST"))
            .and(path("/v1.0/users/user@example.com/revokeSignInSessions"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": true})),
            )
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, false);
        assert!(integ.terminate_sessions(&ctx).await.is_ok());
    }

    #[tokio::test]
    async fn terminate_sessions_4xx_gives_fatal_not_applied() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        Mock::given(method("POST"))
            .and(path("/v1.0/users/user@example.com/revokeSignInSessions"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, false);
        let err = integ.terminate_sessions(&ctx).await.unwrap_err();
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.code, RotationFailureCode::TargetRejected);
    }

    #[tokio::test]
    async fn terminate_sessions_429_gives_transient() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        Mock::given(method("POST"))
            .and(path("/v1.0/users/user@example.com/revokeSignInSessions"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, false);
        let err = integ.terminate_sessions(&ctx).await.unwrap_err();
        assert_eq!(err.retry, Retry::Transient);
        assert_eq!(err.effect, TargetEffect::NotApplied);
    }

    #[tokio::test]
    async fn missing_tenant_id_gives_credentials_unresolved() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;

        let mut creds = ResolvedCredentials::new();
        creds.insert("CLIENT_ID".to_string(), "cid".to_string());
        creds.insert("CLIENT_SECRET".to_string(), "secret".to_string());

        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, false);
        let err = integ.rotate(&ctx).await.unwrap_err();
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.code, RotationFailureCode::CredentialsUnresolved);
        assert!(
            err.detail.as_str().contains("TENANT_ID"),
            "detail must name the missing suffix: {}",
            err.detail
        );
    }

    #[tokio::test]
    async fn verify_polls_until_timestamp_fresh() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        let now = Utc::now();
        let stale_at = (now - chrono::Duration::minutes(10)).to_rfc3339();
        let fresh_at = (now + chrono::Duration::seconds(1)).to_rfc3339();

        // Stale once, then fresh: earlier-mounted mocks take precedence in wiremock.
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "lastPasswordChangeDateTime": stale_at
                    }))
                    .insert_header("content-type", "application/json"),
            )
            .up_to_n_times(1)
            .mount(&graph)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "lastPasswordChangeDateTime": fresh_at
                    }))
                    .insert_header("content-type", "application/json"),
            )
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx_started_at(creds, "user@example.com", "P@ss1", now);
        let integ = EntraIntegration::new_with_bases_and_timings(
            false,
            login.uri(),
            graph.uri(),
            VerifyTimings {
                max_wait: Duration::from_millis(500),
                poll_interval: Duration::from_millis(10),
                ..VerifyTimings::ZERO
            },
        );
        assert!(integ.verify(&ctx).await.is_ok());
    }

    #[tokio::test]
    async fn verify_times_out_when_timestamp_stays_stale() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;

        let now = Utc::now();
        let stale_at = (now - chrono::Duration::minutes(10)).to_rfc3339();

        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "lastPasswordChangeDateTime": stale_at
                    }))
                    .insert_header("content-type", "application/json"),
            )
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx_started_at(creds, "user@example.com", "P@ss1", now);
        let integ = EntraIntegration::new_with_bases_and_timings(
            false,
            login.uri(),
            graph.uri(),
            VerifyTimings {
                max_wait: Duration::from_millis(100),
                poll_interval: Duration::from_millis(10),
                ..VerifyTimings::ZERO
            },
        );
        let err = integ.verify(&ctx).await.unwrap_err();
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::Applied);
        assert_eq!(err.code, RotationFailureCode::VerificationFailed);
    }

    // ----- PAM-724: baseline before the reset -----

    fn fixed_time(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[tokio::test]
    async fn rotate_reads_baseline_before_patch_and_stores_it() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";
        let before = fixed_time("2026-01-01T00:00:00Z");

        mount_token_ok(&login, tenant, "tok").await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .and(query_param("$select", "lastPasswordChangeDateTime"))
            .respond_with(last_change_response(Some(before)))
            .expect(1)
            .mount(&graph)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        integration(&login, &graph, false)
            .rotate(&ctx)
            .await
            .unwrap();

        assert_eq!(
            ctx.password_changed_before_rotate.get(),
            Some(&PasswordChangeBaseline::Known(before))
        );
        let methods: Vec<String> = graph
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.method.to_string())
            .collect();
        assert_eq!(methods, ["GET", "PATCH"]);
    }

    async fn assert_rotate_ignores_baseline_read_status(status: u16) {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&graph)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        integration(&login, &graph, false)
            .rotate(&ctx)
            .await
            .unwrap();
        assert_eq!(
            ctx.password_changed_before_rotate.get(),
            Some(&PasswordChangeBaseline::Unavailable),
            "status {status}"
        );
    }

    #[tokio::test]
    async fn rotate_ignores_forbidden_baseline_read() {
        assert_rotate_ignores_baseline_read_status(403).await;
    }

    #[tokio::test]
    async fn rotate_ignores_server_error_baseline_read() {
        assert_rotate_ignores_baseline_read_status(503).await;
    }

    #[tokio::test]
    async fn rotate_null_baseline_stores_none_and_verify_uses_slack() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";
        let now = Utc::now();

        mount_token_ok(&login, tenant, "tok").await;
        // Null on the baseline read, then within the slack window on the verify poll.
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(last_change_response(None))
            .up_to_n_times(1)
            .mount(&graph)
            .await;
        mount_last_change(
            &graph,
            "user@example.com",
            Some(now - chrono::Duration::seconds(120)),
        )
        .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx_started_at(creds, "user@example.com", "P@ss1", now);
        let integ = integration(&login, &graph, false);
        integ.rotate(&ctx).await.unwrap();
        assert_eq!(
            ctx.password_changed_before_rotate.get(),
            Some(&PasswordChangeBaseline::Unavailable)
        );
        integ.verify(&ctx).await.unwrap();
    }

    async fn assert_retried_rotate_keeps_baseline(
        first_read: Option<DateTime<Utc>>,
        expected: PasswordChangeBaseline,
    ) {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(last_change_response(first_read))
            .expect(1)
            .mount(&graph)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, false);
        integ.rotate(&ctx).await.unwrap();
        integ.rotate(&ctx).await.unwrap();
        assert_eq!(ctx.password_changed_before_rotate.get(), Some(&expected));
    }

    #[tokio::test]
    async fn retried_rotate_keeps_known_baseline() {
        let first = fixed_time("2026-01-01T00:00:00Z");
        assert_retried_rotate_keeps_baseline(Some(first), PasswordChangeBaseline::Known(first))
            .await;
    }

    // A null first read must be kept too, not replaced by a later (our own) change.
    #[tokio::test]
    async fn retried_rotate_keeps_unavailable_baseline() {
        assert_retried_rotate_keeps_baseline(None, PasswordChangeBaseline::Unavailable).await;
    }

    #[tokio::test]
    async fn retry_after_patch_5xx_reports_the_patch_error_not_the_baseline() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;
        // The retry doesn't re-read the baseline, so the PATCH's Unknown error is what's reported.
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&graph)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(503))
            .expect(2)
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, false);
        for _ in 0..2 {
            let err = integ.rotate(&ctx).await.unwrap_err();
            assert_eq!(err.retry, Retry::Transient);
            assert_eq!(err.effect, TargetEffect::Unknown);
        }
        let gets = graph
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method == wiremock::http::Method::GET)
            .count();
        assert_eq!(gets, 1);
    }

    #[tokio::test]
    async fn verify_rejects_unchanged_timestamp_equal_to_baseline() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";
        let now = Utc::now();
        // A previous rotation's change, inside the 5 minute slack window.
        let previous = now - chrono::Duration::seconds(60);

        mount_token_ok(&login, tenant, "tok").await;
        mount_last_change(&graph, "user@example.com", Some(previous)).await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx_started_at(creds, "user@example.com", "P@ss1", now);
        ctx.password_changed_before_rotate
            .set(PasswordChangeBaseline::Known(previous))
            .unwrap();
        let err = integration(&login, &graph, false)
            .verify(&ctx)
            .await
            .unwrap_err();
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::Applied);
        assert_eq!(err.code, RotationFailureCode::VerificationFailed);
        assert!(err.detail.as_str().contains("StalePasswordChangeTimestamp"));
    }

    #[tokio::test]
    async fn verify_polls_until_timestamp_passes_baseline() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";
        let baseline = fixed_time("2026-01-01T00:00:00Z");

        mount_token_ok(&login, tenant, "tok").await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(last_change_response(Some(baseline)))
            .up_to_n_times(1)
            .mount(&graph)
            .await;
        mount_last_change(
            &graph,
            "user@example.com",
            Some(baseline + chrono::Duration::seconds(1)),
        )
        .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        ctx.password_changed_before_rotate
            .set(PasswordChangeBaseline::Known(baseline))
            .unwrap();
        let integ = EntraIntegration::new_with_bases_and_timings(
            false,
            login.uri(),
            graph.uri(),
            VerifyTimings {
                max_wait: Duration::from_millis(500),
                poll_interval: Duration::from_millis(10),
                ..VerifyTimings::ZERO
            },
        );
        integ.verify(&ctx).await.unwrap();
    }
}
