//! Service accounts of Secrets Manager.

mod create;
mod service_account_response;

pub use create::{ServiceAccountCreateRequest, encrypt_service_account};
pub use service_account_response::ServiceAccountResponse;
