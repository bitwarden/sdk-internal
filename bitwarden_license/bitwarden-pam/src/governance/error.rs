use bitwarden_core::{ApiError, MissingFieldError};
use bitwarden_error::bitwarden_error;
use thiserror::Error;

/// Errors returned from [`super::GovernanceClient`] operations.
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum GovernanceError {
    /// The server response was missing a field required to build the requested type.
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    /// The server returned a negative value for a count, which can never be valid.
    #[error("The server returned a negative value for `{0}`")]
    NegativeCount(&'static str),
    /// A network or (de)serialization error occurred while calling the server.
    #[error(transparent)]
    Api(#[from] ApiError),
}
