use bitwarden_core::ApiError;
use bitwarden_error::bitwarden_error;
use thiserror::Error;

use crate::error::PamDecodeError;

/// Errors returned from [`super::GovernanceClient`] operations.
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum GovernanceError {
    /// A server response could not be decoded into the requested type.
    #[error(transparent)]
    Decode(#[from] PamDecodeError),
    /// A network or (de)serialization error occurred while calling the server, including the
    /// server refusing the read (the caller lacks the permission, or the feature or plan is off).
    #[error(transparent)]
    Api(#[from] ApiError),
}
