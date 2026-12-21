use bitwarden_error::bitwarden_error;
use thiserror::Error;

use crate::login::api::response::{
    InvalidGrantError, LoginErrorApiResponse, OAuth2ErrorApiResponse,
};

/// Errors that can occur when logging in with a personal API key.
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum ApiKeyLoginError {
    /// The server rejected the API key's client ID or client secret.
    #[error("Invalid API key provided.")]
    InvalidApiKey,

    /// An unknown or unexpected error occurred during login, including network errors and
    /// malformed server responses. The contained string describes what went wrong.
    #[error("Unknown API key login error: {0}")]
    Unknown(String),
}

impl From<LoginErrorApiResponse> for ApiKeyLoginError {
    fn from(error: LoginErrorApiResponse) -> Self {
        fn describe(error_description: Option<String>) -> String {
            error_description.unwrap_or_else(|| "no error description".to_string())
        }

        let oauth_error = match error {
            LoginErrorApiResponse::OAuth2Error(oauth_error) => oauth_error,
            LoginErrorApiResponse::UnexpectedError(msg) => {
                return Self::Unknown(format!("Unexpected error: {msg}"));
            }
        };

        match oauth_error {
            OAuth2ErrorApiResponse::InvalidClient { .. } => Self::InvalidApiKey,
            OAuth2ErrorApiResponse::InvalidGrant { error_description } => {
                Self::Unknown(match error_description {
                    Some(InvalidGrantError::Unknown(code)) => {
                        format!("Invalid grant - unknown error: {code}")
                    }
                    Some(other) => format!("Invalid grant: {other:?}"),
                    None => "Invalid grant with no error description".to_string(),
                })
            }
            OAuth2ErrorApiResponse::InvalidRequest { error_description } => {
                Self::Unknown(format!("Invalid request: {}", describe(error_description)))
            }
            OAuth2ErrorApiResponse::UnauthorizedClient { error_description } => Self::Unknown(
                format!("Unauthorized client: {}", describe(error_description)),
            ),
            OAuth2ErrorApiResponse::UnsupportedGrantType { error_description } => Self::Unknown(
                format!("Unsupported grant type: {}", describe(error_description)),
            ),
            OAuth2ErrorApiResponse::InvalidScope { error_description } => {
                Self::Unknown(format!("Invalid scope: {}", describe(error_description)))
            }
            OAuth2ErrorApiResponse::InvalidTarget { error_description } => {
                Self::Unknown(format!("Invalid target: {}", describe(error_description)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_client_is_an_invalid_api_key() {
        let error: ApiKeyLoginError =
            LoginErrorApiResponse::OAuth2Error(OAuth2ErrorApiResponse::InvalidClient {
                error_description: None,
            })
            .into();

        assert!(matches!(error, ApiKeyLoginError::InvalidApiKey));
    }

    #[test]
    fn other_oauth_errors_are_unknown_with_their_description() {
        let error: ApiKeyLoginError =
            LoginErrorApiResponse::OAuth2Error(OAuth2ErrorApiResponse::InvalidScope {
                error_description: Some("scope not allowed".to_string()),
            })
            .into();

        match error {
            ApiKeyLoginError::Unknown(msg) => assert_eq!(msg, "Invalid scope: scope not allowed"),
            other => panic!("Expected Unknown, got {other:?}"),
        }
    }

    #[test]
    fn unexpected_errors_are_unknown() {
        let error: ApiKeyLoginError =
            LoginErrorApiResponse::UnexpectedError("Network timeout".to_string()).into();

        match error {
            ApiKeyLoginError::Unknown(msg) => assert_eq!(msg, "Unexpected error: Network timeout"),
            other => panic!("Expected Unknown, got {other:?}"),
        }
    }
}
