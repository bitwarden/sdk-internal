use std::fmt;

use bitwarden_core::Client;
use bitwarden_encoding::B64Url;
use bitwarden_sensitive_value::{ExposeSensitive, SensitiveString};

use super::{OidcExchangeError, OidcExchangeResponse};

const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const SUBJECT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
const SCOPE: &str = "api.secrets";
/// Upper bound for the response body that is read and parsed.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Only `https` Identity URLs are accepted, unless plain `http` was explicitly allowed. Only
/// test-only constructors can allow it.
fn check_https(url: &str, allow_insecure_http: bool) -> Result<(), OidcExchangeError> {
    let https = url
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    if https || allow_insecure_http {
        Ok(())
    } else {
        Err(OidcExchangeError::InsecureIdentityUrl)
    }
}

/// Reads the response body, failing once it exceeds [`MAX_RESPONSE_BYTES`].
async fn read_capped(
    #[cfg_attr(target_arch = "wasm32", allow(unused_mut))] mut response: reqwest::Response,
) -> Result<Vec<u8>, OidcExchangeError> {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_RESPONSE_BYTES as u64)
    {
        return Err(OidcExchangeError::ResponseTooLarge);
    }
    // `reqwest::Response::chunk` is not available on wasm, where the body is buffered instead.
    #[cfg(target_arch = "wasm32")]
    {
        let body = response
            .bytes()
            .await
            .map_err(|_| OidcExchangeError::Transport)?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(OidcExchangeError::ResponseTooLarge);
        }
        Ok(body.to_vec())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| OidcExchangeError::Transport)?
        {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(OidcExchangeError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

/// Parameters of a token exchange.
pub struct OidcExchangeRequest {
    /// Identifier of the decrypt-only key, sent as the client id.
    pub api_key_id: String,
    /// Client secret of the decrypt-only key.
    pub client_secret: SensitiveString,
    /// The workload identity token (JWT) to exchange.
    pub subject_token: SensitiveString,
}

impl fmt::Debug for OidcExchangeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcExchangeRequest")
            .field("api_key_id", &self.api_key_id)
            .finish_non_exhaustive()
    }
}

/// Client for the OIDC token-exchange grant.
#[derive(Clone)]
pub struct OidcExchangeClient {
    client: Client,
    allow_insecure_http: bool,
}

impl OidcExchangeClient {
    /// Creates a new client on top of the given core client.
    pub fn new(client: Client) -> Self {
        Self {
            client,
            allow_insecure_http: false,
        }
    }

    /// Like [`Self::new`], but also accepts a plain `http` Identity URL. Test-only.
    #[cfg(test)]
    pub(crate) fn new_allow_insecure_http(client: Client) -> Self {
        Self {
            client,
            allow_insecure_http: true,
        }
    }

    /// Exchanges a workload identity token for an access token and encrypted payload.
    ///
    /// The subject token's `aud` claim is decoded without verifying the signature and must equal
    /// the configured Identity URL (exact match after removing one trailing `/` from both sides),
    /// otherwise no request is made.
    pub async fn exchange(
        &self,
        request: OidcExchangeRequest,
    ) -> Result<OidcExchangeResponse, OidcExchangeError> {
        let configurations = self.client.internal.get_api_configurations();
        exchange_at(
            &configurations.identity_config.client,
            &configurations.identity_config.base_path,
            request,
            self.allow_insecure_http,
        )
        .await
    }
}

/// Performs the exchange against the Identity URL `identity_base_path`, using the SDK's
/// configured Identity HTTP client (proxy, timeouts, client certificate; redirects disabled).
/// Used directly by token renewal, which only has the Identity configuration and no core client.
pub(crate) async fn exchange_at(
    http: &reqwest_middleware::ClientWithMiddleware,
    identity_base_path: &str,
    request: OidcExchangeRequest,
    allow_insecure_http: bool,
) -> Result<OidcExchangeResponse, OidcExchangeError> {
    check_audience(request.subject_token.expose(), identity_base_path)?;

    let url = format!("{}/connect/token", identity_base_path.trim_end_matches('/'));
    let client_id = request.api_key_id.as_str();

    check_https(&url, allow_insecure_http)?;

    let response = http
        .post(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::CACHE_CONTROL, "no-store")
        .form(&[
            ("grant_type", GRANT_TYPE),
            ("client_id", client_id),
            ("client_secret", request.client_secret.expose().as_str()),
            ("subject_token", request.subject_token.expose().as_str()),
            ("subject_token_type", SUBJECT_TOKEN_TYPE),
            ("scope", SCOPE),
        ])
        .send()
        .await
        .map_err(|_| OidcExchangeError::Transport)?;

    let status = response.status();
    let body = read_capped(response).await?;

    if status.is_success() {
        return serde_json::from_slice::<OidcExchangeResponse>(&body).map_err(|_| {
            OidcExchangeError::InvalidResponse {
                status: status.as_u16(),
            }
        });
    }

    Err(OidcExchangeError::OAuth {
        status: status.as_u16(),
        error: parse_oauth_error(&body),
    })
}

/// Extracts the OAuth `error` code. Only short values made of OAuth-safe characters are kept, so
/// arbitrary body text can never end up in an error.
fn parse_oauth_error(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let error = value.get("error")?.as_str()?;
    let valid = !error.is_empty()
        && error.len() <= 64
        && error
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
    valid.then(|| error.to_string())
}

/// Removes at most one trailing `/`. Nothing else is normalised (no case folding, no path
/// stripping, no origin extraction).
fn strip_one_trailing_slash(url: &str) -> &str {
    url.strip_suffix('/').unwrap_or(url)
}

/// Decodes the `aud` claim of a JWT without verifying it and compares it to the configured
/// Identity URL: exact string equality after removing one trailing `/` from both sides.
fn check_audience(subject_token: &str, identity_url: &str) -> Result<(), OidcExchangeError> {
    let mut parts = subject_token.split('.');
    let payload = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(_), Some(payload), Some(_), None) => payload,
        _ => return Err(OidcExchangeError::InvalidSubjectToken),
    };
    let payload = B64Url::try_from(payload).map_err(|_| OidcExchangeError::InvalidSubjectToken)?;
    let claims: serde_json::Value = serde_json::from_slice(payload.as_bytes())
        .map_err(|_| OidcExchangeError::InvalidSubjectToken)?;

    let aud = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(serde_json::Value::Array(a)) if a.len() == 1 => a[0]
            .as_str()
            .ok_or(OidcExchangeError::InvalidSubjectToken)?,
        Some(_) => return Err(OidcExchangeError::AudienceMismatch),
        None => return Err(OidcExchangeError::InvalidSubjectToken),
    };

    if strip_one_trailing_slash(aud) == strip_one_trailing_slash(identity_url) {
        Ok(())
    } else {
        Err(OidcExchangeError::AudienceMismatch)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::{Client as CoreClient, ClientSettings, DeviceType};
    use bitwarden_encoding::B64Url;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_string_contains, header, method, path},
    };

    use super::*;

    fn identity_url(server: &MockServer) -> String {
        format!("http://{}/identity", server.address())
    }

    fn make_client(server: &MockServer) -> OidcExchangeClient {
        let settings = ClientSettings {
            identity_url: identity_url(server),
            api_url: format!("http://{}/api", server.address()),
            user_agent: "Bitwarden Rust-SDK [TEST]".into(),
            device_type: DeviceType::SDK,
            device_identifier: None,
            bitwarden_client_version: None,
            bitwarden_package_type: None,
            ..Default::default()
        };
        OidcExchangeClient::new_allow_insecure_http(CoreClient::new(Some(settings)))
    }

    fn jwt(claims: serde_json::Value) -> String {
        let enc = |v: &[u8]| B64Url::from(v).to_string();
        format!(
            "{}.{}.{}",
            enc(br#"{"alg":"RS256"}"#),
            enc(claims.to_string().as_bytes()),
            enc(b"sig")
        )
    }

    fn request(subject: String) -> OidcExchangeRequest {
        OidcExchangeRequest {
            api_key_id: "11111111-1111-1111-1111-111111111111".into(),
            client_secret: "SECRET-CLIENT".into(),
            subject_token: subject.into(),
        }
    }

    #[tokio::test]
    async fn success_parses_and_sends_expected_form() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .and(header("cache-control", "no-store"))
            .and(body_string_contains(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange",
            ))
            .and(body_string_contains(
                "client_id=11111111-1111-1111-1111-111111111111",
            ))
            .and(body_string_contains("client_secret=SECRET-CLIENT"))
            .and(body_string_contains("scope=api.secrets"))
            .and(body_string_contains(
                "subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "AT",
                "expires_in": 900,
                "token_type": "Bearer",
                "scope": "api.secrets",
                "encrypted_payload": "2.payload",
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let token = jwt(serde_json::json!({ "aud": identity_url(&server) }));
        let response = make_client(&server).exchange(request(token)).await.unwrap();

        assert_eq!(response.access_token.expose(), "AT");
        assert_eq!(response.expires_in, 900);
        assert_eq!(response.encrypted_payload.expose(), "2.payload");
        assert!(!format!("{response:?}").contains("2.payload"));
    }

    #[tokio::test]
    async fn success_without_issued_token_type_is_accepted() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "AT",
                "expires_in": 900,
                "token_type": "Bearer",
                "scope": "api.secrets",
                "encrypted_payload": "2.payload"
            })))
            .mount(&server)
            .await;
        let token = jwt(serde_json::json!({ "aud": [identity_url(&server)] }));
        let response = make_client(&server).exchange(request(token)).await.unwrap();
        assert!(response.issued_token_type.is_none());
    }

    #[tokio::test]
    async fn missing_field_errors_without_body_text() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "LEAKY-ACCESS-TOKEN",
                "expires_in": 900,
                "token_type": "Bearer",
                "scope": "api.secrets"
            })))
            .mount(&server)
            .await;
        let token = jwt(serde_json::json!({ "aud": identity_url(&server) }));
        let err = make_client(&server)
            .exchange(request(token))
            .await
            .unwrap_err();

        assert_eq!(err, OidcExchangeError::InvalidResponse { status: 200 });
        let text = format!("{err} {err:?}");
        for needle in ["LEAKY-ACCESS-TOKEN", "encrypted_payload", "access_token"] {
            assert!(!text.contains(needle), "leaked {needle}");
        }
    }

    #[test]
    fn audience_rule_is_exact_after_one_trailing_slash() {
        let ok =
            |aud: &str, url: &str| check_audience(&jwt(serde_json::json!({ "aud": aud })), url);
        let base = "https://identity.example.com";
        assert!(ok(base, base).is_ok());
        assert!(ok("https://identity.example.com/", base).is_ok());
        assert!(ok(base, "https://identity.example.com/").is_ok());
        // /identity path suffix accepted when configured.
        assert!(ok("https://host/identity", "https://host/identity").is_ok());
        assert!(ok("https://host/identity/", "https://host/identity").is_ok());
        // Other path, origin only, or extra path refused.
        for (aud, url) in [
            ("https://host", "https://host/identity"),
            ("https://host/identity", "https://host"),
            ("https://host/other", "https://host/identity"),
            ("https://host/identity/x", "https://host/identity"),
            ("https://HOST/identity", "https://host/identity"),
            ("https://host/identity//", "https://host/identity"),
        ] {
            assert_eq!(
                ok(aud, url),
                Err(OidcExchangeError::AudienceMismatch),
                "{aud} vs {url}"
            );
        }
    }

    #[tokio::test]
    async fn aud_mismatch_makes_no_request() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        for aud in [
            serde_json::json!("https://evil.example.com"),
            serde_json::json!(["https://evil.example.com"]),
            serde_json::json!(format!("http://{}", server.address())),
            serde_json::json!(format!("http://{}/other", server.address())),
            serde_json::json!([identity_url(&server), "https://other.example.com"]),
        ] {
            let err = make_client(&server)
                .exchange(request(jwt(serde_json::json!({ "aud": aud }))))
                .await
                .unwrap_err();
            assert_eq!(err, OidcExchangeError::AudienceMismatch);
        }

        let err = make_client(&server)
            .exchange(request("not-a-jwt".into()))
            .await
            .unwrap_err();
        assert_eq!(err, OidcExchangeError::InvalidSubjectToken);

        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn oauth_error_is_typed_without_description() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_grant",
                "error_description": "LEAKY-DESCRIPTION"
            })))
            .mount(&server)
            .await;
        let token = jwt(serde_json::json!({ "aud": identity_url(&server) }));
        let err = make_client(&server)
            .exchange(request(token))
            .await
            .unwrap_err();

        assert_eq!(
            err,
            OidcExchangeError::OAuth {
                status: 400,
                error: Some("invalid_grant".into())
            }
        );
        assert!(!format!("{err} {err:?}").contains("LEAKY"));
    }

    #[tokio::test]
    async fn non_json_error_body_is_not_embedded() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(502).set_body_string("<html>LEAKY-HTML</html>"))
            .mount(&server)
            .await;
        let token = jwt(serde_json::json!({ "aud": identity_url(&server) }));
        let err = make_client(&server)
            .exchange(request(token))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            OidcExchangeError::OAuth {
                status: 502,
                error: None
            }
        );
    }

    #[tokio::test]
    async fn redirect_is_not_followed() {
        let server = MockServer::start().await;
        let target = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&target)
            .await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("http://{}/steal", target.address())),
            )
            .mount(&server)
            .await;
        let token = jwt(serde_json::json!({ "aud": identity_url(&server) }));
        let err = make_client(&server)
            .exchange(request(token))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            OidcExchangeError::OAuth {
                status: 307,
                error: None
            }
        );
        assert!(target.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn oversized_body_is_rejected() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("x".repeat(MAX_RESPONSE_BYTES + 1)),
            )
            .mount(&server)
            .await;
        let token = jwt(serde_json::json!({ "aud": identity_url(&server) }));
        let err = make_client(&server)
            .exchange(request(token))
            .await
            .unwrap_err();
        assert_eq!(err, OidcExchangeError::ResponseTooLarge);
    }

    #[test]
    fn check_https_logic() {
        assert!(check_https("https://identity.example.com/connect/token", false).is_ok());
        assert!(check_https("HTTPS://identity.example.com", false).is_ok());
        assert_eq!(
            check_https("http://127.0.0.1:1/x", false),
            Err(OidcExchangeError::InsecureIdentityUrl)
        );
        assert!(check_https("http://127.0.0.1:1/x", true).is_ok());
    }

    #[tokio::test]
    async fn http_identity_url_is_rejected_without_a_request() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let settings = ClientSettings {
            identity_url: identity_url(&server),
            api_url: format!("http://{}/api", server.address()),
            ..Default::default()
        };
        // The production constructor, no test bypass.
        let client = OidcExchangeClient::new(CoreClient::new(Some(settings)));
        let token = jwt(serde_json::json!({ "aud": identity_url(&server) }));
        let err = client.exchange(request(token)).await.unwrap_err();
        assert_eq!(err, OidcExchangeError::InsecureIdentityUrl);
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn request_debug_hides_secrets() {
        let d = format!("{:?}", request("SUBJECT-JWT".into()));
        assert!(!d.contains("SECRET-CLIENT"));
        assert!(!d.contains("SUBJECT-JWT"));
    }
}
