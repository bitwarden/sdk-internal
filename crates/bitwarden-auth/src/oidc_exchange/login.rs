//! Workload identity login: exchange an OIDC token for an access token and open the encrypted
//! payload with a decrypt-only key. Everything stays in memory.

use std::{fmt, sync::Arc};

use bitwarden_access_token::{AccessToken, AccessTokenInvalidError, AccessTokenKind};
use bitwarden_core::auth::login::{
    LoginError, complete_oidc_login,
    oidc_token_source::{OidcTokenSource, OidcTokenSourceError},
};
use bitwarden_sensitive_value::{ExposeSensitive, SensitiveString};
use thiserror::Error;

use super::{OidcExchangeClient, OidcExchangeError, OidcExchangeRequest};
use crate::login::LoginClient;

/// Parameters of a workload identity login.
pub struct OidcLoginRequest {
    /// The decrypt-only key (`0.sm-decrypt.<apiKeyId>.<clientSecret>:<seed>`).
    pub decrypt_key: SensitiveString,
    /// Where the workload identity token is read from. Queried on login and on every renewal.
    pub token_source: Arc<dyn OidcTokenSource>,
}

impl fmt::Debug for OidcLoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcLoginRequest")
            .field("token_source", &self.token_source)
            .finish_non_exhaustive()
    }
}

/// Errors of a workload identity login. Messages never contain key or token material.
#[derive(Debug, Error)]
pub enum OidcLoginError {
    /// The decrypt-only key is malformed.
    #[error(transparent)]
    InvalidKey(#[from] AccessTokenInvalidError),
    /// The workload identity token could not be obtained.
    #[error(transparent)]
    TokenSource(#[from] OidcTokenSourceError),
    /// The token exchange failed.
    #[error(transparent)]
    Exchange(#[from] OidcExchangeError),
    /// The exchange succeeded but the login could not be completed.
    #[error(transparent)]
    Login(#[from] LoginError),
}

impl LoginClient {
    /// Logs in with a decrypt-only key and a workload identity token.
    ///
    /// Exchanges the token, decrypts the payload, initializes single-organization crypto and keeps
    /// the access token in memory. No state file is written; the access token is renewed by
    /// repeating the exchange with a freshly read workload token.
    pub async fn login_oidc(&self, request: OidcLoginRequest) -> Result<(), OidcLoginError> {
        self.login_oidc_with(request, OidcExchangeClient::new(self.client.clone()))
            .await
    }

    /// Test-only variant that accepts a plain `http` Identity URL.
    #[cfg(test)]
    pub(crate) async fn login_oidc_insecure_http(
        &self,
        request: OidcLoginRequest,
    ) -> Result<(), OidcLoginError> {
        self.login_oidc_with(
            request,
            OidcExchangeClient::new_allow_insecure_http(self.client.clone()),
        )
        .await
    }

    async fn login_oidc_with(
        &self,
        request: OidcLoginRequest,
        exchange_client: OidcExchangeClient,
    ) -> Result<(), OidcLoginError> {
        let decrypt_key: Arc<AccessToken> = Arc::new(AccessToken::parse(
            request.decrypt_key.expose(),
            AccessTokenKind::DecryptOnly,
        )?);

        let subject_token = request.token_source.get_token().await?;
        let response = exchange_client
            .exchange(OidcExchangeRequest {
                api_key_id: decrypt_key.client_id(),
                client_secret: SensitiveString::from(decrypt_key.client_secret().expose().as_str()),
                subject_token,
            })
            .await?;

        complete_oidc_login(
            &self.client,
            decrypt_key,
            request.token_source,
            response.access_token.expose_owned(),
            response.expires_in,
            response.encrypted_payload.expose(),
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf};

    use std::sync::Mutex;

    use bitwarden_access_token::make_access_token_secrets;
    use bitwarden_api_api::apis::AuthRequired;
    use bitwarden_core::{
        Client, ClientSettings, DeviceType, OrganizationId,
        key_management::{KeySlotIds, SymmetricKeySlotId},
    };
    use bitwarden_crypto::{KeyStore, SymmetricCryptoKey, SymmetricKeyAlgorithm};
    use bitwarden_encoding::B64Url;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_string_contains, header, method, path},
    };

    use super::*;
    use crate::{
        AuthClientExt,
        oidc_exchange::OidcExchangeError,
        token_management::{SecretsManagerTokenHandler, middleware::MiddlewareExt},
    };

    use bitwarden_core::auth::login::oidc_token_source::FileOidcTokenSource;

    const ORG_ID: &str = "00000000-0000-0000-0000-000000000001";
    const API_KEY_ID: &str = "11111111-1111-1111-1111-111111111111";

    fn b64url(bytes: &[u8]) -> String {
        B64Url::from(bytes).to_string()
    }

    fn jwt(claims: serde_json::Value) -> String {
        format!(
            "{}.{}.{}",
            b64url(br#"{"alg":"RS256"}"#),
            b64url(claims.to_string().as_bytes()),
            b64url(b"sig")
        )
    }

    fn subject_token(aud: &str, jti: &str) -> String {
        jwt(serde_json::json!({ "aud": aud, "jti": jti, "sub": "system:serviceaccount:ns:sa" }))
    }

    fn access_jwt(marker: &str) -> String {
        jwt(serde_json::json!({
            "exp": 4_000_000_000u64,
            "sub": marker,
            "organization": ORG_ID,
            "scope": ["api.secrets"],
        }))
    }

    /// Returns the decrypt-only key string, the encrypted payload and the organization key.
    fn mint() -> (String, String, SymmetricCryptoKey) {
        let org_id: OrganizationId = ORG_ID.parse().unwrap();
        let slot = SymmetricKeySlotId::Organization(org_id);
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let org_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        #[allow(deprecated)]
        store
            .context_mut()
            .set_symmetric_key(slot, org_key.clone())
            .unwrap();
        let secrets =
            make_access_token_secrets(&mut store.context_mut(), slot, AccessTokenKind::DecryptOnly)
                .unwrap();
        let payload = secrets.encrypted_payload.to_string();
        let key = secrets.into_token(API_KEY_ID.parse().unwrap(), "client-secret");
        (key, payload, org_key)
    }

    struct Fixture {
        server: MockServer,
        dir: PathBuf,
        token_file: PathBuf,
        handler: SecretsManagerTokenHandler,
        client: Client,
        key: String,
        payload: String,
        org_key: SymmetricCryptoKey,
    }

    impl Fixture {
        async fn new() -> Self {
            let server = MockServer::start().await;
            let dir = std::env::temp_dir().join(format!("oidc-login-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            let token_file = dir.join("token");
            let handler = SecretsManagerTokenHandler::default();
            handler.allow_insecure_http_for_tests();
            let settings = ClientSettings {
                identity_url: Self::identity_url(&server),
                api_url: format!("http://{}/api", server.address()),
                user_agent: "Bitwarden Rust-SDK [TEST]".into(),
                device_type: DeviceType::SDK,
                device_identifier: None,
                bitwarden_client_version: None,
                bitwarden_package_type: None,
                ..Default::default()
            };
            let client = Client::new_with_token_handler(
                Some(settings),
                std::sync::Arc::new(handler.clone()),
            );
            let (key, payload, org_key) = mint();
            Self {
                server,
                dir,
                token_file,
                handler,
                client,
                key,
                payload,
                org_key,
            }
        }

        fn identity_url(server: &MockServer) -> String {
            format!("http://{}/identity", server.address())
        }

        fn write_token(&self, jti: &str) -> String {
            let token = subject_token(&Self::identity_url(&self.server), jti);
            fs::write(&self.token_file, &token).unwrap();
            token
        }

        fn request(&self) -> OidcLoginRequest {
            OidcLoginRequest {
                decrypt_key: self.key.as_str().into(),
                token_source: Arc::new(FileOidcTokenSource::new(&self.token_file)),
            }
        }

        async fn mock_exchange(&self, subject: &str, access_marker: &str) {
            Mock::given(method("POST"))
                .and(path("/identity/connect/token"))
                .and(body_string_contains(format!("subject_token={subject}")))
                .and(body_string_contains(format!("client_id={API_KEY_ID}")))
                .and(body_string_contains("client_secret=client-secret"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": access_jwt(access_marker),
                    "expires_in": 900,
                    "token_type": "Bearer",
                    "scope": "api.secrets",
                    "encrypted_payload": self.payload,
                    "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                })))
                .expect(1)
                .mount(&self.server)
                .await;
        }

        /// Calls an authenticated API endpoint through the SDK's API client and returns the
        /// status code.
        async fn api_call(&self) -> u16 {
            let config = self.client.internal.get_api_configurations();
            config
                .api_config
                .client
                .get(format!("{}/ping", config.api_config.base_path))
                .with_extension(AuthRequired::Bearer)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }

        async fn mock_api(&self, token: &str, status: u16, times: Option<u64>) {
            let mock = Mock::given(method("GET"))
                .and(path("/api/ping"))
                .and(header("authorization", format!("Bearer {token}").as_str()))
                .respond_with(ResponseTemplate::new(status));
            match times {
                Some(n) => mock.up_to_n_times(n).mount(&self.server).await,
                None => mock.mount(&self.server).await,
            }
        }

        async fn exchange_count(&self) -> usize {
            self.server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.url.path() == "/identity/connect/token")
                .count()
        }

        fn dir_entries(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn login_success_installs_org_key_and_tokens_in_memory() {
        let f = Fixture::new().await;
        let subject = f.write_token("one");
        f.mock_exchange(&subject, "access-one").await;
        let entries_before = f.dir_entries();

        f.client
            .auth_new()
            .login()
            .login_oidc_insecure_http(f.request())
            .await
            .unwrap();

        let (token, _) = f.handler.current_token().await.unwrap();
        assert_eq!(token, access_jwt("access-one"));
        assert_eq!(
            f.handler.get_access_token_organization(),
            Some(ORG_ID.parse().unwrap())
        );
        let slot = SymmetricKeySlotId::Organization(ORG_ID.parse().unwrap());
        #[allow(deprecated)]
        let installed = f
            .client
            .internal
            .get_key_store()
            .context()
            .dangerous_get_symmetric_key(slot)
            .unwrap()
            .clone();
        assert_eq!(installed, f.org_key);
        // No state file or any other artifact is created.
        assert_eq!(f.dir_entries(), entries_before);
    }

    #[tokio::test]
    async fn renewal_rereads_the_token_file() {
        let f = Fixture::new().await;
        let first = f.write_token("one");
        f.mock_exchange(&first, "access-one").await;
        f.client
            .auth_new()
            .login()
            .login_oidc_insecure_http(f.request())
            .await
            .unwrap();

        // The workload token rotates on disk.
        let second = f.write_token("two");
        assert_ne!(first, second);
        f.mock_exchange(&second, "access-two").await;

        let renewed = f.handler.clone().renew_token().await.unwrap();
        assert_eq!(renewed, Some(access_jwt("access-two")));
        let (token, _) = f.handler.current_token().await.unwrap();
        assert_eq!(token, access_jwt("access-two"));
        assert_eq!(f.dir_entries(), vec!["token".to_string()]);
        // `expect(1)` on both mocks is verified when the server drops.
    }

    #[tokio::test]
    async fn audience_mismatch_makes_no_request() {
        let f = Fixture::new().await;
        let token = subject_token("https://other.example.com", "one");
        fs::write(&f.token_file, token).unwrap();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&f.server)
            .await;

        let err = f
            .client
            .auth_new()
            .login()
            .login_oidc_insecure_http(f.request())
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            OidcLoginError::Exchange(OidcExchangeError::AudienceMismatch)
        ));
        assert!(f.handler.current_token().await.is_none());
        assert!(f.server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn rejects_a_non_decrypt_only_key() {
        let f = Fixture::new().await;
        f.write_token("one");
        let mut request = f.request();
        request.decrypt_key =
            "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ=="
                .into();
        let err = f
            .client
            .auth_new()
            .login()
            .login_oidc_insecure_http(request)
            .await
            .unwrap_err();
        assert!(matches!(err, OidcLoginError::InvalidKey(_)));
        assert!(f.server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn request_debug_does_not_leak_the_key() {
        let request = OidcLoginRequest {
            decrypt_key: "0.sm-decrypt.SECRET-KEY".into(),
            token_source: Arc::new(FileOidcTokenSource::new("/tmp/x")),
        };
        assert!(!format!("{request:?}").contains("SECRET-KEY"));
    }

    #[tokio::test]
    async fn login_api_call_and_renewal_with_rotated_token_file() {
        let f = Fixture::new().await;
        let first = f.write_token("one");
        f.mock_exchange(&first, "access-one").await;
        f.client
            .auth_new()
            .login()
            .login_oidc_insecure_http(f.request())
            .await
            .unwrap();

        f.mock_api(&access_jwt("access-one"), 200, Some(1)).await;
        assert_eq!(f.api_call().await, 200);
        assert_eq!(f.exchange_count().await, 1);

        // The workload token rotates on disk and the server rejects the old access token.
        let second = f.write_token("two");
        f.mock_exchange(&second, "access-two").await;
        f.mock_api(&access_jwt("access-one"), 401, None).await;
        f.mock_api(&access_jwt("access-two"), 200, None).await;

        // 401 triggers exactly one re-exchange with the rotated token, then the retry succeeds.
        assert_eq!(f.api_call().await, 200);
        assert_eq!(f.exchange_count().await, 2);
        let (token, _) = f.handler.current_token().await.unwrap();
        assert_eq!(token, access_jwt("access-two"));
        assert_eq!(f.dir_entries(), vec!["token".to_string()]);
    }

    #[tokio::test]
    async fn unauthorized_without_rotation_reexchanges_once() {
        let f = Fixture::new().await;
        let first = f.write_token("one");
        // Same workload token is exchanged twice: login, then the single re-exchange.
        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .and(body_string_contains(format!("subject_token={first}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": access_jwt("access-one"),
                "expires_in": 900,
                "token_type": "Bearer",
                "scope": "api.secrets",
                "encrypted_payload": f.payload,
            })))
            .expect(2)
            .mount(&f.server)
            .await;
        f.client
            .auth_new()
            .login()
            .login_oidc_insecure_http(f.request())
            .await
            .unwrap();
        f.mock_api(&access_jwt("access-one"), 401, None).await;

        // The retry is rejected too and is returned as is: no further exchange happens.
        assert_eq!(f.api_call().await, 401);
        assert_eq!(f.exchange_count().await, 2);
    }

    #[tokio::test]
    async fn renewal_with_wrong_audience_makes_no_request() {
        let f = Fixture::new().await;
        let first = f.write_token("one");
        f.mock_exchange(&first, "access-one").await;
        f.client
            .auth_new()
            .login()
            .login_oidc_insecure_http(f.request())
            .await
            .unwrap();
        let before = f.server.received_requests().await.unwrap().len();

        fs::write(
            &f.token_file,
            subject_token("https://other.example.com", "two"),
        )
        .unwrap();
        let err = f.handler.clone().renew_token().await.unwrap_err();
        assert!(matches!(err, LoginError::OidcExchange(_)));
        assert_eq!(f.server.received_requests().await.unwrap().len(), before);
    }

    /// Bytes of every log line emitted in this test process.
    static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

    /// Installs a process-wide subscriber once. A scoped subscriber is not reliable here: other
    /// tests run in parallel and can register tracing callsites with no subscriber, which
    /// makes the capture order dependent.
    fn capture_logs() {
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(LogBuffer)
                .finish();
            tracing::subscriber::set_global_default(subscriber)
                .expect("no other global tracing subscriber in this test binary");
        });
    }

    #[derive(Clone, Copy)]
    struct LogBuffer;

    impl std::io::Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            LOGS.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
        type Writer = LogBuffer;
        fn make_writer(&'a self) -> Self::Writer {
            *self
        }
    }

    /// Files under `dir` (bounded depth) whose content contains any of `needles`.
    fn files_containing(dir: &std::path::Path, depth: u32, needles: &[&str]) -> Vec<PathBuf> {
        let mut hits = Vec::new();
        let Ok(entries) = fs::read_dir(dir) else {
            return hits;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                if depth > 0 {
                    hits.extend(files_containing(&p, depth - 1, needles));
                }
            } else if meta.is_file()
                && meta.len() < 64 * 1024
                && let Ok(content) = fs::read(&p)
            {
                let text = String::from_utf8_lossy(&content);
                if needles.iter().any(|n| text.contains(n)) {
                    hits.push(p);
                }
            }
        }
        hits
    }

    #[tokio::test]
    async fn no_secret_material_in_trace_logs_or_files() {
        capture_logs();

        let f = Fixture::new().await;
        let first = f.write_token("one");
        f.mock_exchange(&first, "access-one").await;
        f.client
            .auth_new()
            .login()
            .login_oidc_insecure_http(f.request())
            .await
            .unwrap();
        f.mock_api(&access_jwt("access-one"), 200, Some(1)).await;
        assert_eq!(f.api_call().await, 200);

        let second = f.write_token("two");
        f.mock_exchange(&second, "access-two").await;
        f.mock_api(&access_jwt("access-one"), 401, None).await;
        f.mock_api(&access_jwt("access-two"), 200, None).await;
        assert_eq!(f.api_call().await, 200);

        let seed = f.key.rsplit(':').next().unwrap().to_string();
        let first_payload = first.split('.').nth(1).unwrap().to_string();
        let second_payload = second.split('.').nth(1).unwrap().to_string();
        let secrets = [
            first.as_str(),
            second.as_str(),
            first_payload.as_str(),
            second_payload.as_str(),
            &access_jwt("access-one"),
            &access_jwt("access-two"),
            f.payload.as_str(),
            f.key.as_str(),
            seed.as_str(),
            "client-secret",
        ];

        let captured = String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned();
        assert!(!captured.is_empty(), "expected log output to be captured");
        for secret in secrets {
            assert!(!captured.contains(secret), "log output leaked a secret");
        }

        // Nothing is written to disk: no file outside the workload token file contains
        // session or key material.
        let on_disk: Vec<&str> = vec![f.payload.as_str(), seed.as_str()];
        let session = [access_jwt("access-one"), access_jwt("access-two")];
        let mut needles = on_disk;
        needles.extend(session.iter().map(String::as_str));
        let hits = files_containing(&std::env::temp_dir(), 3, &needles);
        assert!(hits.is_empty(), "secret material written to {hits:?}");
        assert_eq!(f.dir_entries(), vec!["token".to_string()]);
    }
}
