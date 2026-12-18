/// Errors returned by the OIDC token-exchange client.
///
/// Variants carry the HTTP status and the OAuth `error` code only. Response bodies, URLs and
/// transport error text are never included, since they may contain secrets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidcExchangeError {
    /// The subject token is not a JWT with a readable `aud` claim.
    #[error("The subject token is malformed")]
    InvalidSubjectToken,

    /// The subject token audience does not match the configured Identity URL. No request was
    /// made.
    #[error("The subject token audience does not match the configured Identity URL")]
    AudienceMismatch,

    /// The server answered with an OAuth error.
    #[error("The token exchange was rejected (status {status}, error {error:?})")]
    OAuth {
        /// HTTP status code.
        status: u16,
        /// The OAuth `error` value, when the server returned a well-formed one.
        error: Option<String>,
    },

    /// A 2xx response that is missing a required field or is not valid JSON.
    #[error("The token exchange response is invalid (status {status})")]
    InvalidResponse {
        /// HTTP status code.
        status: u16,
    },

    /// The configured Identity URL is not `https`. No request was made.
    #[error("The Identity URL must use https")]
    InsecureIdentityUrl,

    /// The response body exceeded the size limit.
    #[error("The token exchange response is too large")]
    ResponseTooLarge,

    /// The request could not be sent or the response could not be read.
    #[error("The token exchange request failed")]
    Transport,
}
