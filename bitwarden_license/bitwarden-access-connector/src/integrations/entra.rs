//! Microsoft Entra ID (Azure AD) integration.
//!
//! Passwords rotate by administrative reset through Microsoft Graph, so the connector never holds
//! the current credential. The Graph token, client secret and new password are never logged.

use std::time::Duration;

use async_trait::async_trait;
use bitwarden_pam::RotationFailureCode;
use bitwarden_sensitive_value::ExposeSensitive as _;
use chrono::{DateTime, Utc};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use url::Url;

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
        // The throwaway client installs the ring provider (idempotent); the real one allows http:// for wiremock.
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

    /// Token endpoint URL for `tenant_id`, built from `login_base`.
    fn token_url(&self, tenant_id: &str) -> Result<Url, IntegrationError> {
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
    async fn graph_token(&self, creds: &EntraCredentials<'_>) -> Result<String, IntegrationError> {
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
    fn graph_user_url(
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

    /// Run the ROPC probe, retrying `AADSTS50126` every `probe_retry_interval` until
    /// `probe_grace` ends.
    ///
    /// Entra can reject a just-reset password for a few minutes, so a wrong-password answer only
    /// counts if it persists to the end of the grace period. Logs one `info` line; the password,
    /// client secret, token and account identity never reach the log.
    async fn ropc_probe(
        &self,
        creds: &EntraCredentials<'_>,
        account_identity: &str,
        new_password: &str,
    ) -> ProbeSummary {
        let started = tokio::time::Instant::now();
        let mut attempts: u32 = 0;
        let last_attempt = loop {
            attempts += 1;
            let attempt = self
                .ropc_attempt(creds, account_identity, new_password)
                .await;
            let elapsed = started.elapsed();
            if attempt.outcome != ProbeOutcome::WrongPassword || elapsed >= self.timings.probe_grace
            {
                break attempt;
            }
            // The last sleep is clamped so the final attempt lands on the grace deadline.
            let sleep_for = self
                .timings
                .probe_retry_interval
                .min(self.timings.probe_grace - elapsed);
            tracing::debug!(
                attempts,
                retry_in_ms = sleep_for.as_millis(),
                "Entra rejected the new password; retrying the probe"
            );
            tokio::time::sleep(sleep_for).await;
        };
        let summary = ProbeSummary {
            attempts,
            last_attempt,
        };
        tracing::info!(
            outcome = ?summary.last_attempt.outcome,
            attempts = summary.attempts,
            elapsed_ms = started.elapsed().as_millis(),
            status = summary.last_attempt.status,
            aadsts = summary.last_attempt.aadsts.as_ref().map(AadstsCode::as_str),
            "Entra verify probe finished"
        );
        summary
    }

    /// One ROPC grant attempt with the new password, which goes only into the form body and is
    /// never stored, logged or returned. The result holds the outcome, the HTTP status if a
    /// response arrived, and the validated AADSTS code if there was one.
    async fn ropc_attempt(
        &self,
        creds: &EntraCredentials<'_>,
        account_identity: &str,
        new_password: &str,
    ) -> ProbeAttempt {
        let Ok(token_url) = self.token_url(creds.tenant_id) else {
            return ProbeAttempt::inconclusive(None);
        };

        // The README's app registration is a confidential client, which Entra requires to
        // authenticate on every token request. Without the secret it answers AADSTS7000218.
        let form = [
            ("grant_type", "password"),
            ("scope", GRAPH_SCOPE),
            ("client_id", creds.client_id),
            ("client_secret", creds.client_secret),
            ("username", account_identity),
            ("password", new_password),
        ];

        let Ok(response) = self.http.post(token_url.as_str()).form(&form).send().await else {
            return ProbeAttempt::inconclusive(None);
        };

        let status = Some(response.status().as_u16());
        if response.status().is_success() {
            // Token issued without MFA challenge; password accepted.
            return ProbeAttempt {
                outcome: ProbeOutcome::Verified,
                status,
                aadsts: None,
            };
        }

        let Ok(body) = response.bytes().await else {
            return ProbeAttempt::inconclusive(status);
        };
        let aadsts = serde_json::from_slice::<RopcErrorBody>(&body)
            .ok()
            .and_then(|b| b.error_description)
            .and_then(|d| AadstsCode::parse(&d));

        let outcome = match aadsts.as_ref().map(AadstsCode::as_str) {
            Some("AADSTS50076" | "AADSTS50079") => ProbeOutcome::Verified,
            Some("AADSTS50126") => ProbeOutcome::WrongPassword,
            _ => ProbeOutcome::Inconclusive,
        };
        ProbeAttempt {
            outcome,
            status,
            aadsts,
        }
    }

    /// Read `lastPasswordChangeDateTime` for `identity`. A read changes nothing, so errors carry
    /// `NotApplied`; `verify` overrides that, since its rotation already applied.
    async fn read_last_password_change(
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

/// What the ROPC probe did: the attempt count and the last attempt. It holds the logged fields
/// except elapsed time, which tests can't compare, and no account identity, password, secret or
/// token.
#[derive(Debug, PartialEq, Eq)]
struct ProbeSummary {
    attempts: u32,
    last_attempt: ProbeAttempt,
}

/// One ROPC attempt: its outcome, the HTTP status if a response arrived, and the validated AADSTS
/// code if there was one.
#[derive(Debug, PartialEq, Eq)]
struct ProbeAttempt {
    outcome: ProbeOutcome,
    status: Option<u16>,
    aadsts: Option<AadstsCode>,
}

impl ProbeAttempt {
    /// An attempt that neither confirmed nor rejected the password, with no AADSTS code.
    fn inconclusive(status: Option<u16>) -> Self {
        Self {
            outcome: ProbeOutcome::Inconclusive,
            status,
            aadsts: None,
        }
    }
}

/// Outcome of the ROPC (Resource Owner Password Credentials) verify probe.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum ProbeOutcome {
    /// Password accepted (or MFA required, confirming the password is correct).
    Verified,
    /// Password rejected (`AADSTS50126`).
    WrongPassword,
    /// Neither confirmed nor rejected; fall back to the directory check.
    Inconclusive,
}

/// The AADSTS code at the start of an `error_description`: its first `:`/whitespace-delimited
/// token, if it matches `^AADSTS[0-9]{1,10}$`.
///
/// The description comes from a response body, so anything else counts as absent, to prevent log
/// injection. `parse` is the only constructor, so holding an `AadstsCode` is the proof that it is
/// safe to log.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AadstsCode(String);

impl AadstsCode {
    /// The leading AADSTS code of `error_description`, or `None` if it isn't a valid one.
    fn parse(error_description: &str) -> Option<Self> {
        let token = error_description
            .split(|c: char| c == ':' || c.is_whitespace())
            .next()?;
        let digits = token.strip_prefix("AADSTS")?;
        let valid = (1..=10).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit());
        valid.then(|| Self(token.to_owned()))
    }

    fn as_str(&self) -> &str {
        &self.0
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

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserResource {
    last_password_change_date_time: Option<DateTime<Utc>>,
}

/// ROPC token-endpoint error body. Only the leading AADSTS code of `error_description` is ever
/// used; the rest of the text can echo user-supplied content.
#[derive(Deserialize)]
struct RopcErrorBody {
    error_description: Option<String>,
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
fn retry_for_status(status: StatusCode) -> Retry {
    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        Retry::Transient
    } else {
        Retry::Permanent
    }
}

/// Maps a send error for a request with no credential effect; always Transient.
fn network_error_before_send(e: reqwest::Error, effect: TargetEffect) -> IntegrationError {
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
fn network_error_after_send(e: reqwest::Error, pre_send_effect: TargetEffect) -> IntegrationError {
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
async fn read_graph_error_code(response: reqwest::Response) -> Option<String> {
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
    use chrono::Utc;
    use uuid::Uuid;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_string_contains, method, path, query_param},
    };

    use super::*;
    use crate::{
        error::Retry,
        integrations::{RotateContext, TargetEffect},
        resolver::ResolvedCredentials,
    };

    fn make_creds(tenant: &str, client_id: &str, secret: &str) -> ResolvedCredentials {
        let mut creds = ResolvedCredentials::new();
        creds.insert("TENANT_ID".to_string(), tenant.to_string());
        creds.insert("CLIENT_ID".to_string(), client_id.to_string());
        creds.insert("CLIENT_SECRET".to_string(), secret.to_string());
        creds
    }

    fn make_ctx(creds: ResolvedCredentials, identity: &str, new_password: &str) -> RotateContext {
        RotateContext::new(
            Uuid::nil(),
            identity.to_string(),
            new_password.to_string(),
            creds,
            Utc::now(),
        )
    }

    fn make_ctx_started_at(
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

    async fn mount_token_ok(server: &MockServer, tenant: &str, bearer: &str) {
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
    async fn mount_last_change(server: &MockServer, identity: &str, at: Option<DateTime<Utc>>) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{identity}")))
            .respond_with(last_change_response(at))
            .mount(server)
            .await;
    }

    fn last_change_response(at: Option<DateTime<Utc>>) -> ResponseTemplate {
        let body = match at {
            Some(at) => serde_json::json!({ "lastPasswordChangeDateTime": at.to_rfc3339() }),
            None => serde_json::json!({ "lastPasswordChangeDateTime": null }),
        };
        ResponseTemplate::new(200)
            .set_body_json(body)
            .insert_header("content-type", "application/json")
    }

    fn integration(login: &MockServer, graph: &MockServer, verify_probe: bool) -> EntraIntegration {
        EntraIntegration::new_with_bases(verify_probe, login.uri(), graph.uri())
    }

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

    // ----- PAM-722: ROPC probe request and logging -----

    fn ropc_error(status: u16, description: &str) -> ResponseTemplate {
        ResponseTemplate::new(status)
            .set_body_json(serde_json::json!({
                "error": "invalid_grant",
                "error_description": description,
            }))
            .insert_header("content-type", "application/json")
    }

    fn ropc_ok() -> ResponseTemplate {
        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({ "access_token": "user-tok" }))
            .insert_header("content-type", "application/json")
    }

    async fn mount_ropc(
        login: &MockServer,
        tenant: &str,
        template: ResponseTemplate,
        n: Option<u64>,
    ) {
        let mut mock = Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(body_string_contains("grant_type=password"))
            .respond_with(template);
        if let Some(n) = n {
            mock = mock.up_to_n_times(n);
        }
        mock.mount(login).await;
    }

    async fn ropc_request_count(login: &MockServer) -> usize {
        login
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| String::from_utf8_lossy(&r.body).contains("grant_type=password"))
            .count()
    }

    fn probe_timings(grace_ms: u64) -> VerifyTimings {
        VerifyTimings {
            probe_grace: Duration::from_millis(grace_ms),
            probe_retry_interval: Duration::from_millis(5),
            ..VerifyTimings::ZERO
        }
    }

    #[tokio::test]
    async fn ropc_probe_form_has_all_fields_including_client_secret() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(body_string_contains("grant_type=password"))
            .and(body_string_contains("client_id=cid"))
            .and(body_string_contains("client_secret=csecret"))
            .and(body_string_contains("username=user%40example.com"))
            .and(body_string_contains("password=P%40ss1"))
            .and(body_string_contains(
                "scope=https%3A%2F%2Fgraph.microsoft.com%2F.default",
            ))
            .respond_with(ropc_ok())
            .expect(1)
            .mount(&login)
            .await;
        mount_token_ok(&login, tenant, "graph-tok").await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, true);
        integ.verify(&ctx).await.unwrap();
    }

    #[tokio::test]
    async fn inconclusive_probe_summary_has_status_and_aadsts_only() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_ropc(
            &login,
            tenant,
            ropc_error(
                401,
                "AADSTS7000218: The request body must contain client_assertion or client_secret.",
            ),
            None,
        )
        .await;

        let creds = make_creds(tenant, "cid", "the-client-secret");
        let integ = integration(&login, &graph, true);
        let ctx = make_ctx(creds, "alice@contoso.example", "Sup3rSecretPw!");
        let creds_ref = EntraCredentials::from_ctx(&ctx).unwrap();
        let summary = integ
            .ropc_probe(&creds_ref, "alice@contoso.example", "Sup3rSecretPw!")
            .await;
        assert_eq!(
            summary,
            ProbeSummary {
                attempts: 1,
                last_attempt: ProbeAttempt {
                    outcome: ProbeOutcome::Inconclusive,
                    status: Some(401),
                    aadsts: AadstsCode::parse("AADSTS7000218"),
                },
            }
        );
    }

    #[test]
    fn aadsts_code_sanitiser() {
        fn code(description: &str) -> Option<String> {
            AadstsCode::parse(description).map(|c| c.as_str().to_owned())
        }

        assert_eq!(code("AADSTS50126: bad"), Some("AADSTS50126".to_owned()));
        assert_eq!(code("AADSTS1"), Some("AADSTS1".to_owned()));
        assert_eq!(
            code("AADSTS1234567890"),
            Some("AADSTS1234567890".to_owned())
        );
        assert_eq!(code("AADSTS12345678901"), None);
        assert_eq!(code("AADSTS"), None);
        assert_eq!(code(""), None);
        assert_eq!(code("aadsts50126"), None);
        assert_eq!(code("AADSTS50126x"), None);
        assert_eq!(code("AADSTS-1"), None);
        assert_eq!(code("AADSTS５０１２６"), None);
        assert_eq!(code("Evil\nAADSTS50126"), None);
        // Only the first token counts, and it is cut at whitespace or a colon.
        assert_eq!(code("AADSTS5012\n6"), Some("AADSTS5012".to_owned()));
        assert_eq!(
            code("AADSTS50126\r\nEvil: 1"),
            Some("AADSTS50126".to_owned())
        );
    }

    // ----- PAM-723: retry wrong password within the grace period -----

    #[tokio::test]
    async fn probe_retries_wrong_password_then_verifies() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        let wrong = "AADSTS50126: Invalid username or password.";
        mount_ropc(&login, tenant, ropc_error(401, wrong), Some(2)).await;
        mount_ropc(&login, tenant, ropc_ok(), None).await;
        mount_token_ok(&login, tenant, "graph-tok").await;

        // Stale, so only the probe can make verify pass.
        let stale = Utc::now() - chrono::Duration::minutes(10);
        mount_last_change(&graph, "user@example.com", Some(stale)).await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = EntraIntegration::new_with_bases_and_timings(
            true,
            login.uri(),
            graph.uri(),
            probe_timings(2000),
        );
        integ.verify(&ctx).await.unwrap();
        assert_eq!(ropc_request_count(&login).await, 3);
    }

    #[tokio::test]
    async fn probe_wrong_password_past_grace_fails_verification() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_ropc(
            &login,
            tenant,
            ropc_error(401, "AADSTS50126: Invalid username or password."),
            None,
        )
        .await;
        mount_token_ok(&login, tenant, "graph-tok").await;
        // A fresh timestamp, which the persistent rejection overrides.
        mount_last_change(
            &graph,
            "user@example.com",
            Some(Utc::now() + chrono::Duration::seconds(1)),
        )
        .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = EntraIntegration::new_with_bases_and_timings(
            true,
            login.uri(),
            graph.uri(),
            probe_timings(100),
        );
        let err = integ.verify(&ctx).await.unwrap_err();
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::Applied);
        assert_eq!(err.code, RotationFailureCode::VerificationFailed);
        assert!(err.detail.as_str().contains("RopcWrongPassword"));
        assert!(ropc_request_count(&login).await > 1);
    }

    #[tokio::test]
    async fn probe_zero_grace_makes_a_single_attempt() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_ropc(
            &login,
            tenant,
            ropc_error(401, "AADSTS50126: Invalid username or password."),
            None,
        )
        .await;
        mount_token_ok(&login, tenant, "graph-tok").await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, true);
        integ.verify(&ctx).await.unwrap_err();
        assert_eq!(ropc_request_count(&login).await, 1);
    }

    #[tokio::test]
    async fn probe_wrong_password_then_inconclusive_falls_back_to_timestamp() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_ropc(
            &login,
            tenant,
            ropc_error(401, "AADSTS50126: Invalid username or password."),
            Some(1),
        )
        .await;
        mount_ropc(
            &login,
            tenant,
            ropc_error(401, "AADSTS7000218: client secret required."),
            None,
        )
        .await;
        mount_token_ok(&login, tenant, "graph-tok").await;

        let now = Utc::now();
        mount_last_change(
            &graph,
            "user@example.com",
            Some(now + chrono::Duration::seconds(1)),
        )
        .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx_started_at(creds, "user@example.com", "P@ss1", now);
        let integ = EntraIntegration::new_with_bases_and_timings(
            true,
            login.uri(),
            graph.uri(),
            probe_timings(2000),
        );
        integ.verify(&ctx).await.unwrap();
        assert_eq!(ropc_request_count(&login).await, 2);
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
