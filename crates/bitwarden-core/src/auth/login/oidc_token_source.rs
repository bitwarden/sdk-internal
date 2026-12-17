//! Sources of OIDC tokens (for example a projected Kubernetes service-account token) used to
//! authenticate a machine account.

use std::{
    fmt,
    io::Read,
    path::{Path, PathBuf},
};

use bitwarden_sensitive_value::SensitiveString;
use thiserror::Error;
use zeroize::Zeroize;

/// Maximum accepted size of a token file, in bytes.
const MAX_TOKEN_FILE_SIZE: u64 = 16 * 1024;

/// Errors returned while obtaining an OIDC token. Messages never contain token content.
#[derive(Debug, Error)]
pub enum OidcTokenSourceError {
    /// The token file could not be opened or read.
    #[error("Failed to read OIDC token file: {0:?}")]
    Read(std::io::ErrorKind),
    /// The token file is larger than the allowed maximum.
    #[error("OIDC token file exceeds the maximum size of {MAX_TOKEN_FILE_SIZE} bytes")]
    TooLarge,
    /// The token file is not valid UTF-8.
    #[error("OIDC token file is not valid UTF-8")]
    InvalidEncoding,
    /// The token is empty.
    #[error("OIDC token is empty")]
    Empty,
}

/// A source of an OIDC token. Implementations are queried on every login or renewal, so rotated
/// tokens are picked up.
#[async_trait::async_trait]
pub trait OidcTokenSource: Send + Sync + fmt::Debug {
    /// Returns the current token.
    async fn get_token(&self) -> Result<SensitiveString, OidcTokenSourceError>;
}

/// Reads a token from a file, such as a projected service-account token. The file is re-opened
/// on every call.
#[derive(Debug, Clone)]
pub struct FileOidcTokenSource {
    path: PathBuf,
}

impl FileOidcTokenSource {
    /// Creates a source reading from `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The path the token is read from.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self) -> Result<SensitiveString, OidcTokenSourceError> {
        let file =
            std::fs::File::open(&self.path).map_err(|e| OidcTokenSourceError::Read(e.kind()))?;
        let mut buf = Vec::new();
        // Read one byte past the cap to detect oversize files without reading them fully.
        file.take(MAX_TOKEN_FILE_SIZE + 1)
            .read_to_end(&mut buf)
            .map_err(|e| OidcTokenSourceError::Read(e.kind()))?;
        if buf.len() as u64 > MAX_TOKEN_FILE_SIZE {
            buf.zeroize();
            return Err(OidcTokenSourceError::TooLarge);
        }
        let mut text = match String::from_utf8(buf) {
            Ok(text) => text,
            Err(e) => {
                let mut bytes = e.into_bytes();
                bytes.zeroize();
                return Err(OidcTokenSourceError::InvalidEncoding);
            }
        };
        let trimmed = text.trim_end();
        let result = if trimmed.is_empty() {
            Err(OidcTokenSourceError::Empty)
        } else {
            Ok(SensitiveString::from(trimmed))
        };
        text.zeroize();
        result
    }
}

#[async_trait::async_trait]
impl OidcTokenSource for FileOidcTokenSource {
    async fn get_token(&self) -> Result<SensitiveString, OidcTokenSourceError> {
        self.read()
    }
}

/// Wraps a token that was provided directly.
pub struct StaticOidcTokenSource {
    token: SensitiveString,
}

impl StaticOidcTokenSource {
    /// Creates a source that always returns `token`.
    pub fn new(token: SensitiveString) -> Self {
        Self { token }
    }
}

impl fmt::Debug for StaticOidcTokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticOidcTokenSource")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[async_trait::async_trait]
impl OidcTokenSource for StaticOidcTokenSource {
    async fn get_token(&self) -> Result<SensitiveString, OidcTokenSourceError> {
        use bitwarden_sensitive_value::ExposeSensitive;
        Ok(SensitiveString::from(self.token.expose().as_str()))
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_sensitive_value::ExposeSensitive;

    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("oidc-token-{}-{name}", std::process::id()))
    }

    #[tokio::test]
    async fn file_source_trims_and_rotates() {
        let path = temp_path("rotate");
        std::fs::write(&path, "token-one\n").unwrap();
        let source = FileOidcTokenSource::new(&path);
        assert_eq!(source.get_token().await.unwrap().expose(), "token-one");

        std::fs::write(&path, "token-two \r\n").unwrap();
        assert_eq!(source.get_token().await.unwrap().expose(), "token-two");
        std::fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn file_source_rejects_oversize() {
        let path = temp_path("big");
        std::fs::write(&path, "a".repeat(MAX_TOKEN_FILE_SIZE as usize + 1)).unwrap();
        let err = FileOidcTokenSource::new(&path)
            .get_token()
            .await
            .unwrap_err();
        assert!(matches!(err, OidcTokenSourceError::TooLarge));
        std::fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn file_source_accepts_exactly_max_size() {
        let path = temp_path("max");
        std::fs::write(&path, "a".repeat(MAX_TOKEN_FILE_SIZE as usize)).unwrap();
        assert!(FileOidcTokenSource::new(&path).get_token().await.is_ok());
        std::fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn file_source_missing_file_does_not_leak() {
        let path = temp_path("missing");
        let err = FileOidcTokenSource::new(&path)
            .get_token()
            .await
            .unwrap_err();
        assert!(matches!(err, OidcTokenSourceError::Read(_)));
        let msg = format!("{err} {err:?}");
        assert!(!msg.contains(path.to_str().unwrap()));
    }

    #[tokio::test]
    async fn file_source_invalid_utf8_does_not_leak() {
        let path = temp_path("utf8");
        std::fs::write(&path, [b's', b'e', b'c', 0xff, 0xfe]).unwrap();
        let err = FileOidcTokenSource::new(&path)
            .get_token()
            .await
            .unwrap_err();
        assert!(matches!(err, OidcTokenSourceError::InvalidEncoding));
        assert!(!format!("{err} {err:?}").contains("sec"));
        std::fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn file_source_empty_file_errors() {
        let path = temp_path("empty");
        std::fs::write(&path, "  \n").unwrap();
        let err = FileOidcTokenSource::new(&path)
            .get_token()
            .await
            .unwrap_err();
        assert!(matches!(err, OidcTokenSourceError::Empty));
        std::fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn static_source_returns_token() {
        let source = StaticOidcTokenSource::new(SensitiveString::from("static-token"));
        assert_eq!(source.get_token().await.unwrap().expose(), "static-token");
        assert_eq!(source.get_token().await.unwrap().expose(), "static-token");
    }

    // `Sensitive` Debug output is only redacted when `dangerous-crypto-debug` is off.
    #[cfg(not(feature = "dangerous-crypto-debug"))]
    #[test]
    fn debug_redacts_token() {
        let source = StaticOidcTokenSource::new(SensitiveString::from("super-secret"));
        assert!(!format!("{source:?}").contains("super-secret"));
        let token = SensitiveString::from("super-secret");
        assert!(!format!("{token:?}").contains("super-secret"));
    }
}
