//! Microsoft Entra ID (Azure AD) integration.
//!
//! Passwords rotate by administrative reset through Microsoft Graph, so the connector never holds
//! the current credential. The Graph token, client secret and new password are never logged.

use std::time::Duration;

use async_trait::async_trait;
use bitwarden_pam::RotationFailureCode;
use bitwarden_sensitive_value::ExposeSensitive as _;
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use url::Url;

use super::{Integration, IntegrationError, RotateContext, TargetEffect};
use crate::error::{Retry, SafeDetail};

const DEFAULT_LOGIN_BASE: &str = "https://login.microsoftonline.com";

const DEFAULT_GRAPH_BASE: &str = "https://graph.microsoft.com";

const GRAPH_SCOPE: &str = "https://graph.microsoft.com/.default";

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Clock-slack tolerance for the `lastPasswordChangeDateTime` freshness check. It applies only
/// when there is no baseline from before the reset (the property was null or absent then).
const VERIFY_CLOCK_SLACK: chrono::Duration = chrono::Duration::seconds(300);

/// How long `verify` polls Graph for a fresh `lastPasswordChangeDateTime`.
const VERIFY_MAX_WAIT: Duration = Duration::from_secs(60);

/// How often `verify` polls Graph for `lastPasswordChangeDateTime`.
const VERIFY_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// How long the ROPC probe keeps retrying `AADSTS50126`, measured from the first attempt. Entra can
/// reject a just-reset password for a few minutes (one success was seen after about 2m51s).
const VERIFY_PROBE_GRACE: Duration = Duration::from_secs(300);

/// Wait before the first probe retry. Each further wait doubles, up to `VERIFY_PROBE_MAX_DELAY`.
const VERIFY_PROBE_INITIAL_DELAY: Duration = Duration::from_secs(10);

/// Upper bound on the wait between probe retries.
const VERIFY_PROBE_MAX_DELAY: Duration = Duration::from_secs(60);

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
    /// Wait before the first probe retry.
    probe_initial_delay: Duration,
    /// Cap on the doubling wait between probe retries.
    probe_max_delay: Duration,
}

impl VerifyTimings {
    const PRODUCTION: Self = Self {
        max_wait: VERIFY_MAX_WAIT,
        poll_interval: VERIFY_POLL_INTERVAL,
        probe_grace: VERIFY_PROBE_GRACE,
        probe_initial_delay: VERIFY_PROBE_INITIAL_DELAY,
        probe_max_delay: VERIFY_PROBE_MAX_DELAY,
    };

    /// A single probe attempt and a single poll.
    #[cfg(test)]
    const ZERO: Self = Self {
        max_wait: Duration::ZERO,
        poll_interval: Duration::ZERO,
        probe_grace: Duration::ZERO,
        probe_initial_delay: Duration::ZERO,
        probe_max_delay: Duration::ZERO,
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

    /// Run the ROPC probe, retrying `AADSTS50126` with backoff until `probe_grace` ends.
    ///
    /// Entra can reject a just-reset password for a few minutes, so a wrong-password answer only
    /// counts if it persists to the end of the grace period. A verified or inconclusive answer
    /// stops the probing at once. Logs one `info` line with the outcome; the password, client
    /// secret, token and account identity never reach the log.
    async fn ropc_probe(
        &self,
        creds: &EntraCredentials<'_>,
        account_identity: &str,
        new_password: &str,
    ) -> ProbeResult {
        let started = tokio::time::Instant::now();
        let grace_deadline = started + self.timings.probe_grace;
        let mut delay = self.timings.probe_initial_delay;
        let mut attempts: u32 = 0;

        loop {
            attempts += 1;
            let attempt = self
                .ropc_attempt(creds, account_identity, new_password)
                .await;
            let elapsed_ms = started.elapsed().as_millis();

            match attempt {
                ProbeAttempt::Verified { mfa_code } => {
                    tracing::info!(
                        outcome = "verified",
                        mfa_prompt = mfa_code.is_some(),
                        aadsts = mfa_code.as_ref().map(AadstsCode::as_str),
                        attempts,
                        elapsed_ms,
                        "Entra verify probe finished"
                    );
                    return ProbeResult::Verified;
                }
                ProbeAttempt::Inconclusive(reason) => {
                    tracing::info!(
                        outcome = "inconclusive",
                        reason = %reason,
                        attempts,
                        elapsed_ms,
                        "Entra verify probe finished; falling back to the timestamp check"
                    );
                    return ProbeResult::Inconclusive;
                }
                ProbeAttempt::WrongPassword => {
                    let now = tokio::time::Instant::now();
                    if now >= grace_deadline {
                        tracing::info!(
                            outcome = "wrong_password",
                            aadsts = "AADSTS50126",
                            attempts,
                            elapsed_ms,
                            "Entra verify probe finished"
                        );
                        return ProbeResult::WrongPassword;
                    }
                    // The last sleep is clamped so the final attempt lands on the deadline.
                    let sleep_for = delay.min(grace_deadline - now);
                    tracing::debug!(
                        attempts,
                        retry_in_ms = sleep_for.as_millis(),
                        "Entra rejected the new password; retrying the probe"
                    );
                    tokio::time::sleep(sleep_for).await;
                    delay = delay.saturating_mul(2).min(self.timings.probe_max_delay);
                }
            }
        }
    }

    /// One ROPC grant attempt with the new password, which goes only into the form body and is
    /// never stored, logged or returned.
    async fn ropc_attempt(
        &self,
        creds: &EntraCredentials<'_>,
        account_identity: &str,
        new_password: &str,
    ) -> ProbeAttempt {
        let token_url = match self.token_url(creds.tenant_id) {
            Ok(u) => u,
            Err(_) => return ProbeAttempt::Inconclusive(InconclusiveReason::InvalidLoginBase),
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

        let response = match self.http.post(token_url.as_str()).form(&form).send().await {
            Ok(r) => r,
            Err(_) => return ProbeAttempt::Inconclusive(InconclusiveReason::Network),
        };

        let status = response.status();
        if status.is_success() {
            // Token issued without MFA challenge; password accepted.
            return ProbeAttempt::Verified { mfa_code: None };
        }

        let body = match response.bytes().await {
            Ok(b) => b,
            Err(_) => return ProbeAttempt::Inconclusive(InconclusiveReason::UnparseableBody),
        };

        let parsed: serde_json::Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return ProbeAttempt::Inconclusive(InconclusiveReason::UnparseableBody),
        };

        // The AADSTS code is the first colon/whitespace-delimited token in `error_description`.
        // The rest of the description is never read or logged.
        let code = parsed
            .get("error_description")
            .and_then(|v| v.as_str())
            .and_then(|desc| {
                desc.split(|c: char| c == ':' || c.is_whitespace())
                    .next()
                    .and_then(AadstsCode::parse)
            });

        match code {
            Some(code) => match code.as_str() {
                "AADSTS50076" | "AADSTS50079" => ProbeAttempt::Verified {
                    mfa_code: Some(code),
                },
                "AADSTS50126" => ProbeAttempt::WrongPassword,
                _ => ProbeAttempt::Inconclusive(InconclusiveReason::Aadsts(code)),
            },
            None => ProbeAttempt::Inconclusive(InconclusiveReason::HttpStatus(status.as_u16())),
        }
    }

    /// Graph URL for reading only `lastPasswordChangeDateTime`.
    fn last_password_change_url(&self, identity: &str) -> Result<Url, IntegrationError> {
        let mut url = self.graph_user_url(identity, &[])?;
        url.set_query(Some("$select=lastPasswordChangeDateTime"));
        Ok(url)
    }

    /// Read `lastPasswordChangeDateTime` from `url`. Callers map the failure to their own
    /// [`IntegrationError`], since the effect on the credential differs before and after the reset.
    async fn read_last_password_change(
        &self,
        url: &Url,
        bearer: &str,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, GraphReadFailure> {
        let response = self
            .http
            .get(url.as_str())
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(GraphReadFailure::Send)?;

        let status = response.status();
        let status_u16 = status.as_u16();

        if !status.is_success() {
            let graph_code = read_graph_error_code(response).await;
            return Err(GraphReadFailure::Status {
                status: status_u16,
                graph_code,
            });
        }

        let user: UserResource =
            response
                .json()
                .await
                .map_err(|source| GraphReadFailure::Body {
                    status: status_u16,
                    source,
                })?;
        Ok(user.last_password_change_date_time)
    }
}

/// Why reading `lastPasswordChangeDateTime` failed.
enum GraphReadFailure {
    Send(reqwest::Error),
    Status {
        status: u16,
        graph_code: Option<String>,
    },
    Body {
        status: u16,
        source: reqwest::Error,
    },
}

/// A validated AADSTS error code, safe to log.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AadstsCode(String);

impl AadstsCode {
    /// Accepts only `^AADSTS[0-9]{1,10}$`. The code comes from a response body, so anything else
    /// counts as absent, to prevent log injection.
    fn parse(raw: &str) -> Option<Self> {
        let digits = raw.strip_prefix("AADSTS")?;
        let valid = (1..=10).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit());
        valid.then(|| Self(raw.to_owned()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a single probe attempt could not decide, in a form that is safe to log.
#[derive(Debug, PartialEq, Eq)]
enum InconclusiveReason {
    /// Entra answered with an AADSTS code the connector doesn't act on.
    Aadsts(AadstsCode),
    /// An error status with no usable AADSTS code.
    HttpStatus(u16),
    /// The request failed to send or complete.
    Network,
    /// The response body could not be read or parsed.
    UnparseableBody,
    /// The configured login base is not a usable URL.
    InvalidLoginBase,
}

impl std::fmt::Display for InconclusiveReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Aadsts(code) => write!(f, "{}", code.as_str()),
            Self::HttpStatus(status) => write!(f, "HTTP {status} without an AADSTS code"),
            Self::Network => f.write_str("network error"),
            Self::UnparseableBody => f.write_str("unparseable response body"),
            Self::InvalidLoginBase => f.write_str("invalid login base"),
        }
    }
}

/// Outcome of one ROPC attempt.
#[derive(Debug, PartialEq, Eq)]
enum ProbeAttempt {
    /// Token issued, or an MFA prompt (`mfa_code`) that confirms the password.
    Verified { mfa_code: Option<AadstsCode> },
    /// Password rejected (`AADSTS50126`).
    WrongPassword,
    /// Neither confirmed nor rejected.
    Inconclusive(InconclusiveReason),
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
    last_password_change_date_time: Option<chrono::DateTime<chrono::Utc>>,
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

/// Maps a failed baseline read in `rotate`. Nothing has been applied yet, so the effect is always
/// `NotApplied`.
fn baseline_read_error(failure: GraphReadFailure) -> IntegrationError {
    match failure {
        GraphReadFailure::Send(e) => network_error_before_send(e, TargetEffect::NotApplied),
        GraphReadFailure::Status { status, graph_code } => {
            let detail = SafeDetail::from_http_status_and_graph_code(status, graph_code.as_deref());
            if status == 429 || status >= 500 {
                IntegrationError::new(
                    Retry::Transient,
                    TargetEffect::NotApplied,
                    RotationFailureCode::TargetUnreachable,
                    detail,
                )
            } else {
                IntegrationError::new(
                    Retry::Permanent,
                    TargetEffect::NotApplied,
                    RotationFailureCode::TargetRejected,
                    detail,
                )
            }
        }
        GraphReadFailure::Body { status, source } => IntegrationError::new(
            Retry::Permanent,
            TargetEffect::NotApplied,
            RotationFailureCode::TargetRejected,
            SafeDetail::from_http_status_and_graph_code(status, None),
        )
        .with_source(source),
    }
}

/// Maps a failed directory read in `verify`. The rotation already applied, so the effect is
/// always `Applied`.
fn verify_read_error(failure: GraphReadFailure) -> IntegrationError {
    match failure {
        // Network error during verify: password was already changed.
        GraphReadFailure::Send(e) => IntegrationError::new(
            Retry::Transient,
            TargetEffect::Applied,
            RotationFailureCode::TargetUnreachable,
            SafeDetail::from_kind("NetworkError"),
        )
        .with_source(e),
        // HTTP failures end the poll loop; the executor retries Transient ones.
        GraphReadFailure::Status { status, graph_code } => {
            let retry = if status == 429 || status >= 500 {
                Retry::Transient
            } else {
                Retry::Permanent
            };
            IntegrationError::new(
                retry,
                TargetEffect::Applied,
                RotationFailureCode::TargetUnreachable,
                SafeDetail::from_http_status_and_graph_code(status, graph_code.as_deref()),
            )
        }
        GraphReadFailure::Body { status, source } => IntegrationError::new(
            Retry::Permanent,
            TargetEffect::Applied,
            RotationFailureCode::VerificationFailed,
            SafeDetail::from_http_status_and_graph_code(status, None),
        )
        .with_source(source),
    }
}

#[async_trait]
impl Integration for EntraIntegration {
    /// Read `lastPasswordChangeDateTime` as the baseline for `verify`, then reset the password
    /// with `PATCH /v1.0/users/{identity}` and a `passwordProfile` body. A failed baseline read
    /// is `NotApplied`, since nothing has changed yet. For the reset, 429 is `NotApplied`, 5xx is
    /// `Unknown`, and other rejections are permanent.
    async fn rotate(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        let creds = EntraCredentials::from_ctx(ctx)?;
        let bearer = self.graph_token(&creds).await?;

        let baseline_url = self.last_password_change_url(&ctx.account_identity)?;
        let baseline = self
            .read_last_password_change(&baseline_url, &bearer)
            .await
            .map_err(baseline_read_error)?;
        if let Some(baseline) = baseline {
            // Keep the first value across executor retries of `rotate`: retries within an attempt
            // set the same password, so any change after the first baseline is ours.
            let _ = ctx.password_changed_before_rotate.set(baseline);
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
    /// than the baseline read before the reset, or, with no baseline, one no older than the
    /// rotation start minus a clock allowance. Errors carry `Applied`.
    async fn verify(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        let creds = EntraCredentials::from_ctx(ctx)?;
        let bearer = self.graph_token(&creds).await.map_err(|mut e| {
            // The rotation already applied.
            e.effect = TargetEffect::Applied;
            e
        })?;

        if self.verify_probe {
            let probe_result = self
                .ropc_probe(&creds, &ctx.account_identity, ctx.new_password.as_str())
                .await;

            match probe_result {
                ProbeResult::Verified => return Ok(()),
                ProbeResult::WrongPassword => {
                    return Err(IntegrationError::new(
                        Retry::Permanent,
                        TargetEffect::Applied,
                        RotationFailureCode::VerificationFailed,
                        SafeDetail::from_kind("RopcWrongPassword"),
                    ));
                }
                ProbeResult::Inconclusive => {
                    // Fall through to the directory poll.
                }
            }
        }

        // Directory poll: tolerates Graph eventual-consistency lag.
        let url = self.last_password_change_url(&ctx.account_identity)?;

        let deadline = tokio::time::Instant::now() + self.timings.max_wait;

        loop {
            let changed_at = self
                .read_last_password_change(&url, &bearer)
                .await
                .map_err(verify_read_error)?;

            let is_fresh = match (changed_at, ctx.password_changed_before_rotate.get()) {
                (Some(changed_at), Some(baseline)) => changed_at > *baseline,
                (Some(changed_at), None) => {
                    changed_at >= ctx.rotation_started_at - VERIFY_CLOCK_SLACK
                }
                (None, _) => false,
            };

            if is_fresh {
                return Ok(());
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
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

        if status_u16 == 429 || status_u16 >= 500 {
            Err(IntegrationError::new(
                Retry::Transient,
                TargetEffect::NotApplied,
                RotationFailureCode::TargetUnreachable,
                detail,
            ))
        } else {
            // 4xx
            Err(IntegrationError::new(
                Retry::Permanent,
                TargetEffect::NotApplied,
                RotationFailureCode::TargetRejected,
                detail,
            ))
        }
    }
}

/// Result of the ROPC (Resource Owner Password Credentials) verify probe.
#[derive(Debug, PartialEq, Eq)]
enum ProbeResult {
    /// Password accepted (or MFA required, confirming the password is correct).
    Verified,
    /// Password rejected (`AADSTS50126`).
    WrongPassword,
    /// Outcome inconclusive; fall back to the directory check.
    Inconclusive,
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
        RotateContext {
            target_system_id: Uuid::nil(),
            account_identity: identity.to_string(),
            new_password: new_password.to_string(),
            creds,
            rotation_started_at: Utc::now(),
            password_changed_before_rotate: std::sync::OnceLock::new(),
        }
    }

    fn make_ctx_started_at(
        creds: ResolvedCredentials,
        identity: &str,
        new_password: &str,
        rotation_started_at: chrono::DateTime<Utc>,
    ) -> RotateContext {
        RotateContext {
            target_system_id: Uuid::nil(),
            account_identity: identity.to_string(),
            new_password: new_password.to_string(),
            creds,
            rotation_started_at,
            password_changed_before_rotate: std::sync::OnceLock::new(),
        }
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

    /// Mount a persistent `GET` returning `lastPasswordChangeDateTime`, or none when `None`.
    async fn mount_baseline(
        server: &MockServer,
        identity: &str,
        at: Option<chrono::DateTime<Utc>>,
    ) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{identity}")))
            .respond_with(last_change_response(at))
            .mount(server)
            .await;
    }

    fn last_change_response(at: Option<chrono::DateTime<Utc>>) -> ResponseTemplate {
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

        mount_baseline(&graph, "user@example.com", None).await;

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

        mount_baseline(&graph, "user@example.com", None).await;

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

        mount_baseline(&graph, "user@example.com", None).await;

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

        mount_baseline(&graph, "missing-user", None).await;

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

        mount_baseline(&graph, "some-user", None).await;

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

        mount_baseline(&graph, "some-user", None).await;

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

        mount_baseline(&graph, "some-user", None).await;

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
        mount_baseline(&graph, "some-user", None).await;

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
        mount_baseline(&graph, "some-user", None).await;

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
            probe_initial_delay: Duration::from_millis(5),
            probe_max_delay: Duration::from_millis(20),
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

    #[derive(Clone, Default)]
    struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureWriter;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[tokio::test]
    async fn inconclusive_probe_is_logged_without_secrets() {
        let capture = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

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
        mount_token_ok(&login, tenant, "graph-tok-SENTINEL").await;
        mount_baseline(&graph, "alice@contoso.example", Some(Utc::now())).await;

        let creds = make_creds(tenant, "cid", "the-client-secret");
        let ctx = make_ctx(creds, "alice@contoso.example", "Sup3rSecretPw!");
        let integ = integration(&login, &graph, true);
        integ.verify(&ctx).await.unwrap();

        let logged = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(logged.contains("AADSTS7000218"), "log: {logged}");
        assert!(logged.contains("inconclusive"), "log: {logged}");
        for secret in [
            "Sup3rSecretPw!",
            "the-client-secret",
            "alice@contoso.example",
            "graph-tok-SENTINEL",
            "client_assertion",
        ] {
            assert!(!logged.contains(secret), "{secret} leaked: {logged}");
        }
    }

    #[test]
    fn aadsts_code_sanitiser() {
        assert!(AadstsCode::parse("AADSTS50126").is_some());
        assert!(AadstsCode::parse("AADSTS1").is_some());
        assert!(AadstsCode::parse("AADSTS1234567890").is_some());
        assert!(AadstsCode::parse("AADSTS12345678901").is_none());
        assert!(AadstsCode::parse("AADSTS").is_none());
        assert!(AadstsCode::parse("").is_none());
        assert!(AadstsCode::parse("aadsts50126").is_none());
        assert!(AadstsCode::parse("AADSTS50126x").is_none());
        assert!(AadstsCode::parse("AADSTS5012\n6").is_none());
        assert!(AadstsCode::parse("AADSTS50126\r\nEvil: 1").is_none());
        assert!(AadstsCode::parse("AADSTS-1").is_none());
        assert!(AadstsCode::parse("AADSTS５０１２６").is_none());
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
        mount_baseline(&graph, "user@example.com", Some(stale)).await;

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
        mount_baseline(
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
        mount_baseline(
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

    fn fixed_time(s: &str) -> chrono::DateTime<Utc> {
        chrono::DateTime::parse_from_rfc3339(s)
            .unwrap()
            .with_timezone(&Utc)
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

        assert_eq!(ctx.password_changed_before_rotate.get(), Some(&before));
        let methods: Vec<String> = graph
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.method.to_string())
            .collect();
        assert_eq!(methods, ["GET", "PATCH"]);
    }

    #[tokio::test]
    async fn rotate_baseline_403_is_rejected_and_sends_no_patch() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": { "code": "Authorization_RequestDenied", "message": "nope" }
            })))
            .mount(&graph)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let err = integration(&login, &graph, false)
            .rotate(&ctx)
            .await
            .unwrap_err();
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.code, RotationFailureCode::TargetRejected);
        assert!(err.detail.as_str().contains("Authorization_RequestDenied"));
    }

    #[tokio::test]
    async fn rotate_baseline_503_is_transient_not_applied() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";

        mount_token_ok(&login, tenant, "tok").await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&graph)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let err = integration(&login, &graph, false)
            .rotate(&ctx)
            .await
            .unwrap_err();
        assert_eq!(err.retry, Retry::Transient);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.code, RotationFailureCode::TargetUnreachable);
    }

    #[tokio::test]
    async fn rotate_null_baseline_stores_nothing_and_verify_uses_slack() {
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
        mount_baseline(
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
        assert!(ctx.password_changed_before_rotate.get().is_none());
        integ.verify(&ctx).await.unwrap();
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
        mount_baseline(&graph, "user@example.com", Some(previous)).await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx_started_at(creds, "user@example.com", "P@ss1", now);
        ctx.password_changed_before_rotate.set(previous).unwrap();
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
        mount_baseline(
            &graph,
            "user@example.com",
            Some(baseline + chrono::Duration::seconds(1)),
        )
        .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        ctx.password_changed_before_rotate.set(baseline).unwrap();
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

    #[tokio::test]
    async fn retried_rotate_keeps_first_baseline() {
        let login = MockServer::start().await;
        let graph = MockServer::start().await;
        let tenant = "t1";
        let first = fixed_time("2026-01-01T00:00:00Z");
        let second = fixed_time("2026-01-01T00:05:00Z");

        mount_token_ok(&login, tenant, "tok").await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/user@example.com"))
            .respond_with(last_change_response(Some(first)))
            .up_to_n_times(1)
            .mount(&graph)
            .await;
        mount_baseline(&graph, "user@example.com", Some(second)).await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&graph)
            .await;

        let creds = make_creds(tenant, "cid", "csecret");
        let ctx = make_ctx(creds, "user@example.com", "P@ss1");
        let integ = integration(&login, &graph, false);
        integ.rotate(&ctx).await.unwrap();
        integ.rotate(&ctx).await.unwrap();
        assert_eq!(ctx.password_changed_before_rotate.get(), Some(&first));
    }
}
