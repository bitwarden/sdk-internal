use serde::Deserialize;

use super::{EntraCredentials, EntraIntegration, GRAPH_SCOPE};

impl EntraIntegration {
    /// Run the ROPC probe, retrying `AADSTS50126` every `probe_retry_interval` until
    /// `probe_grace` ends.
    ///
    /// Entra can reject a just-reset password for a few minutes, so a wrong-password answer only
    /// counts if it persists to the end of the grace period. Logs one `info` line; the password,
    /// client secret, token and account identity never reach the log.
    pub(super) async fn ropc_probe(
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
}

/// What the ROPC probe did: the attempt count and the last attempt. It holds the logged fields
/// except elapsed time, which tests can't compare, and no account identity, password, secret or
/// token.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ProbeSummary {
    attempts: u32,
    pub(super) last_attempt: ProbeAttempt,
}

/// One ROPC attempt: its outcome, the HTTP status if a response arrived, and the validated AADSTS
/// code if there was one.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ProbeAttempt {
    pub(super) outcome: ProbeOutcome,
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
pub(super) enum ProbeOutcome {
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

/// ROPC token-endpoint error body. Only the leading AADSTS code of `error_description` is ever
/// used; the rest of the text can echo user-supplied content.
#[derive(Deserialize)]
struct RopcErrorBody {
    error_description: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitwarden_pam::RotationFailureCode;
    use chrono::Utc;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_string_contains, method, path},
    };

    use super::{
        super::{VerifyTimings, test_support::*},
        *,
    };
    use crate::{
        error::Retry,
        integrations::{Integration, TargetEffect},
    };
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
}
