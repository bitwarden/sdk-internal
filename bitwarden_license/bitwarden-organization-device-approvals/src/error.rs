use bitwarden_core::ApiError;
use bitwarden_error::bitwarden_error;
use thiserror::Error;

/// Errors returned from [`crate::OrganizationDeviceApprovalsClient`] operations.
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum OrganizationDeviceApprovalsError {
    /// A network request to the server failed.
    #[error(transparent)]
    Api(#[from] ApiError),
}
