//! Service accounts of Secrets Manager.

mod create;

pub use create::{ServiceAccountCreateRequest, encrypt_service_account};
