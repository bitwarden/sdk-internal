//! Platform code
//!
//! Currently contains logic for fetching a users api key.

mod get_user_api_key;
mod platform_client;
mod secret_verification_request;
mod state_client;

pub(crate) use get_user_api_key::get_user_api_key;
pub use get_user_api_key::{UserApiKeyError, UserApiKeyResponse};
pub use platform_client::PlatformClient;
pub use secret_verification_request::SecretVerificationRequest;
pub use state_client::StateClient;
