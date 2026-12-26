//! Error types for API operations.

use std::{error, fmt};

use serde::{Deserialize, Serialize};

/// Response content from a failed API call.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ResponseContent {
    /// HTTP status code of the response.
    #[serde(with = "crate::status_code_serializer")]
    pub status: reqwest::StatusCode,
    /// Response body content.
    pub message: String,
}

impl ResponseContent {
    /// Creates the response content for a failed API call.
    pub fn new(status: reqwest::StatusCode, message: String) -> Self {
        Self { status, message }
    }
}

/// Errors that can occur during API operations.
#[derive(Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error), uniffi(flat_error))]
pub enum ApiError {
    /// Error from the reqwest HTTP client.
    Reqwest(reqwest::Error),
    /// Error from the reqwest middleware.
    ReqwestMiddleware(reqwest_middleware::Error),
    /// JSON serialization/deserialization error.
    Serde(serde_json::Error),
    /// I/O error.
    Io(std::io::Error),
    /// API returned an error response.
    Response(ResponseContent),
}

/// Error alias for backwards compatibility, prefer `ApiError` instead.
pub type Error = ApiError;

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (module, e) = match self {
            Error::Reqwest(e) => ("reqwest", e.to_string()),
            Error::ReqwestMiddleware(e) => ("reqwest-middleware", e.to_string()),
            Error::Serde(e) => ("serde", e.to_string()),
            Error::Io(e) => ("IO", e.to_string()),
            Error::Response(e) => (
                "response",
                format!("status code {}: {}", e.status, e.message),
            ),
        };
        write!(f, "error in {}: {}", module, e)
    }
}

impl error::Error for ApiError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        Some(match self {
            Error::Reqwest(e) => e,
            Error::ReqwestMiddleware(e) => e,
            Error::Serde(e) => e,
            Error::Io(e) => e,
            Error::Response(_) => return None,
        })
    }
}

impl From<reqwest::Error> for ApiError {
    fn from(e: reqwest::Error) -> Self {
        Self::Reqwest(e)
    }
}

impl From<reqwest_middleware::Error> for ApiError {
    fn from(e: reqwest_middleware::Error) -> Self {
        Self::ReqwestMiddleware(e)
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        Self::Serde(e)
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ResponseContent> for ApiError {
    fn from(value: ResponseContent) -> Self {
        Self::Response(value)
    }
}
