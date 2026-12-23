use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest_middleware::{Middleware, Next};
use url::Host;

/// Asks the host application whether the SDK may connect to an address on the local network.
///
/// Android requires a runtime permission for local-network traffic, and a request sent without it
/// times out instead of failing.
#[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
#[async_trait::async_trait]
pub trait LocalNetworkCallback: Send + Sync {
    /// Returns `true` to proceed, or `false` to fail the request with
    /// [`LocalNetworkAccessDeniedError`]. An error fails the request with that error.
    ///
    /// `host` is the hostname or IP address from the request URL.
    ///
    /// Awaiting a user prompt here is fine, but for hostname URLs this runs inside the connect
    /// timeout (30 seconds by default). A slower answer fails the request with a timeout.
    ///
    /// Concurrent requests can call it at the same time. After it returns `true`, the client stops
    /// calling it.
    async fn on_local_network_request(
        &self,
        host: String,
    ) -> Result<bool, LocalNetworkCallbackError>;
}

/// A [`LocalNetworkCallback`] failed before deciding whether to allow the request.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum LocalNetworkCallbackError {
    /// The host application could not decide. It reaches the SDK logs, so it must not contain
    /// secrets.
    #[error("Local network callback failed: {reason}")]
    Failed {
        /// Description of the failure.
        reason: String,
    },
}

#[cfg(feature = "uniffi")]
impl From<uniffi::UnexpectedUniFFICallbackError> for LocalNetworkCallbackError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed { reason: e.reason }
    }
}

/// Wraps a [`LocalNetworkCallback`] so that after it returns `true`, the client stops calling it.
/// Android grants local-network access to the whole app, and revoking it restarts the app.
pub struct CachingLocalNetworkCallback {
    callback: Arc<dyn LocalNetworkCallback>,
    allowed: AtomicBool,
}

impl CachingLocalNetworkCallback {
    /// Wraps `callback`.
    pub fn new(callback: Arc<dyn LocalNetworkCallback>) -> Self {
        Self {
            callback,
            allowed: AtomicBool::new(false),
        }
    }
}

#[async_trait::async_trait]
impl LocalNetworkCallback for CachingLocalNetworkCallback {
    async fn on_local_network_request(
        &self,
        host: String,
    ) -> Result<bool, LocalNetworkCallbackError> {
        if self.allowed.load(Ordering::Acquire) {
            return Ok(true);
        }
        let allowed = self.callback.on_local_network_request(host).await?;
        if allowed {
            self.allowed.store(true, Ordering::Release);
        }
        Ok(allowed)
    }
}

/// The host application's [`LocalNetworkCallback`] denied a request to a local-network address.
#[derive(Debug, thiserror::Error)]
#[error("Local network access was denied by the client")]
pub struct LocalNetworkAccessDeniedError;

/// DNS resolver that invokes a [`LocalNetworkCallback`] when a hostname resolves to a
/// local-network address. reqwest calls it only when opening a new connection.
///
/// reqwest skips the resolver for URLs whose host is an IP address, so pair it with
/// [`LocalNetworkMiddleware`].
pub struct LocalNetworkResolver {
    callback: Arc<dyn LocalNetworkCallback>,
}

impl LocalNetworkResolver {
    /// Creates a resolver that consults `callback` for local-network addresses.
    pub fn new(callback: Arc<dyn LocalNetworkCallback>) -> Self {
        Self { callback }
    }
}

impl Resolve for LocalNetworkResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let callback = self.callback.clone();
        Box::pin(async move {
            // Port 0 matches reqwest's default resolver. The connector sets the real port.
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if addrs.iter().any(|addr| is_local_network(addr.ip()))
                && !callback
                    .on_local_network_request(name.as_str().to_owned())
                    .await?
            {
                return Err(LocalNetworkAccessDeniedError.into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Middleware that invokes a [`LocalNetworkCallback`] before sending a request whose URL host is a
/// local-network IP address. Hostnames are left to [`LocalNetworkResolver`].
pub struct LocalNetworkMiddleware {
    callback: Arc<dyn LocalNetworkCallback>,
}

impl LocalNetworkMiddleware {
    /// Creates a middleware that consults `callback` for local-network IP addresses.
    pub fn new(callback: Arc<dyn LocalNetworkCallback>) -> Self {
        Self { callback }
    }
}

#[async_trait::async_trait]
impl Middleware for LocalNetworkMiddleware {
    async fn handle(
        &self,
        req: reqwest::Request,
        extensions: &mut http::Extensions,
        next: Next<'_>,
    ) -> reqwest_middleware::Result<reqwest::Response> {
        let ip: Option<IpAddr> = match req.url().host() {
            Some(Host::Ipv4(ip)) => Some(ip.into()),
            Some(Host::Ipv6(ip)) => Some(ip.into()),
            Some(Host::Domain(_)) | None => None,
        };
        if let Some(ip) = ip.filter(|ip| is_local_network(*ip)) {
            let allowed = self
                .callback
                .on_local_network_request(ip.to_string())
                .await
                .map_err(reqwest_middleware::Error::middleware)?;
            if !allowed {
                return Err(reqwest_middleware::Error::middleware(
                    LocalNetworkAccessDeniedError,
                ));
            }
        }
        next.run(req, extensions).await
    }
}

/// Private (RFC 1918), loopback, and link-local IPv4, and loopback, unique-local, and link-local
/// IPv6. IPv4-mapped IPv6 addresses are classified by their IPv4 address.
fn is_local_network(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_local_network(v4.into()),
            None => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::{error::Error, sync::Mutex};

    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

    use super::*;

    struct TestCallback {
        /// `None` makes the callback fail.
        allow: Option<bool>,
        hosts: Mutex<Vec<String>>,
    }

    impl TestCallback {
        fn new(allow: Option<bool>) -> Arc<Self> {
            Arc::new(Self {
                allow,
                hosts: Mutex::new(Vec::new()),
            })
        }

        fn hosts(&self) -> Vec<String> {
            self.hosts.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl LocalNetworkCallback for TestCallback {
        async fn on_local_network_request(
            &self,
            host: String,
        ) -> Result<bool, LocalNetworkCallbackError> {
            self.hosts.lock().unwrap().push(host);
            self.allow.ok_or_else(|| LocalNetworkCallbackError::Failed {
                reason: "test failure".to_owned(),
            })
        }
    }

    fn client(callback: Arc<TestCallback>) -> reqwest_middleware::ClientWithMiddleware {
        let http = crate::new_http_client_builder()
            .dns_resolver(LocalNetworkResolver::new(callback.clone()))
            .build()
            .unwrap();
        reqwest_middleware::ClientBuilder::new(http)
            .with(LocalNetworkMiddleware::new(callback))
            .build()
    }

    async fn server(expected_requests: u64) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(expected_requests)
            .mount(&server)
            .await;
        server
    }

    fn localhost_url(server: &MockServer) -> String {
        format!("http://localhost:{}/", server.address().port())
    }

    fn has_cause<E: Error + Send + Sync + 'static>(error: &reqwest_middleware::Error) -> bool {
        match error {
            reqwest_middleware::Error::Middleware(e) => e.is::<E>(),
            reqwest_middleware::Error::Reqwest(e) => {
                let mut source = e.source();
                while let Some(e) = source {
                    if e.is::<E>() {
                        return true;
                    }
                    source = e.source();
                }
                false
            }
        }
    }

    fn is_denied(error: &reqwest_middleware::Error) -> bool {
        has_cause::<LocalNetworkAccessDeniedError>(error)
    }

    fn is_callback_error(error: &reqwest_middleware::Error) -> bool {
        has_cause::<LocalNetworkCallbackError>(error)
    }

    #[test]
    fn classifies_local_network_addresses() {
        let local = [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.10",
            "127.0.0.1",
            "169.254.1.1",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:192.168.1.10",
        ];
        for ip in local {
            assert!(
                is_local_network(ip.parse().unwrap()),
                "{ip} should be local"
            );
        }

        let public = [
            "8.8.8.8",
            "172.32.0.1",
            "100.64.0.1",
            "203.0.113.1",
            "2001:db8::1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ];
        for ip in public {
            assert!(
                !is_local_network(ip.parse().unwrap()),
                "{ip} should not be local"
            );
        }
    }

    #[tokio::test]
    async fn sends_local_ip_request_when_callback_allows() {
        let server = server(1).await;
        let callback = TestCallback::new(Some(true));

        let response = client(callback.clone()).get(server.uri()).send().await;

        assert_eq!(response.unwrap().status(), 200);
        assert_eq!(callback.hosts(), ["127.0.0.1"]);
    }

    #[tokio::test]
    async fn fails_local_ip_request_when_callback_denies() {
        let server = server(0).await;
        let callback = TestCallback::new(Some(false));

        let error = client(callback.clone())
            .get(server.uri())
            .send()
            .await
            .unwrap_err();

        assert!(is_denied(&error), "unexpected error: {error:?}");
        assert_eq!(callback.hosts(), ["127.0.0.1"]);
    }

    #[tokio::test]
    async fn fails_local_ip_request_when_callback_errors() {
        let server = server(0).await;
        let callback = TestCallback::new(None);

        let error = client(callback.clone())
            .get(server.uri())
            .send()
            .await
            .unwrap_err();

        assert!(is_callback_error(&error), "unexpected error: {error:?}");
    }

    #[tokio::test]
    async fn sends_local_hostname_request_when_callback_allows() {
        let server = server(2).await;
        let callback = TestCallback::new(Some(true));
        let client = client(callback.clone());

        for _ in 0..2 {
            let response = client.get(localhost_url(&server)).send().await;
            assert_eq!(response.unwrap().status(), 200);
        }

        // The second request reuses the pooled connection, so the resolver runs once.
        assert_eq!(callback.hosts(), ["localhost"]);
    }

    #[tokio::test]
    async fn fails_local_hostname_request_when_callback_denies() {
        let server = server(0).await;
        let callback = TestCallback::new(Some(false));

        let error = client(callback.clone())
            .get(localhost_url(&server))
            .send()
            .await
            .unwrap_err();

        assert!(is_denied(&error), "unexpected error: {error:?}");
        assert_eq!(callback.hosts(), ["localhost"]);
    }

    #[tokio::test]
    async fn fails_local_hostname_request_when_callback_errors() {
        let server = server(0).await;
        let callback = TestCallback::new(None);

        let error = client(callback.clone())
            .get(localhost_url(&server))
            .send()
            .await
            .unwrap_err();

        assert!(is_callback_error(&error), "unexpected error: {error:?}");
    }

    #[tokio::test]
    async fn caching_callback_asks_again_after_a_denial() {
        let callback = TestCallback::new(Some(false));
        let caching = CachingLocalNetworkCallback::new(callback.clone());

        for _ in 0..2 {
            let allowed = caching.on_local_network_request("a".to_owned()).await;
            assert!(!allowed.unwrap());
        }

        assert_eq!(callback.hosts(), ["a", "a"]);
    }

    #[tokio::test]
    async fn caching_callback_remembers_an_allow() {
        let callback = TestCallback::new(Some(true));
        let caching = CachingLocalNetworkCallback::new(callback.clone());

        for _ in 0..2 {
            let allowed = caching.on_local_network_request("a".to_owned()).await;
            assert!(allowed.unwrap());
        }

        assert_eq!(callback.hosts(), ["a"]);
    }

    #[tokio::test]
    async fn unresolvable_hostname_skips_callback() {
        let callback = TestCallback::new(Some(false));
        let resolver = LocalNetworkResolver::new(callback.clone());

        let result = resolver
            .resolve("nonexistent.invalid".parse().unwrap())
            .await;

        assert!(result.is_err());
        assert!(callback.hosts().is_empty());
    }
}
