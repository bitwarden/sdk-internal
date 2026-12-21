//! Personal API key authentication for Bitwarden users.
//!
//! Logs in with the OAuth 2.0 client credentials grant, using a personal API key's
//! `client_id` (`user.<user id>`) and `client_secret`. The server returns the same tokens and
//! user decryption options as a password login, so the caller unlocks the account the same way
//! afterwards. The API key grant has no refresh token: log in again when the access token expires.
//!
//! # Example
//!
//! ```rust,no_run
//! # use bitwarden_auth::AuthClient;
//! # use bitwarden_auth::login::login_via_api_key::ApiKeyLoginRequest;
//! # use bitwarden_auth::login::models::{LoginDeviceRequest, LoginResponse};
//! # use bitwarden_core::{Client, DeviceType};
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let auth_client = AuthClient::new(Client::new(None));
//!
//! let response = auth_client
//!     .login()
//!     .login_via_api_key(ApiKeyLoginRequest {
//!         client_id: "user.00000000-0000-0000-0000-000000000000".to_string(),
//!         client_secret: "client-secret".to_string(),
//!         device: LoginDeviceRequest {
//!             device_type: DeviceType::SDK,
//!             device_identifier: "device-id".to_string(),
//!             device_name: "My Device".to_string(),
//!             device_push_token: None,
//!         },
//!     })
//!     .await?;
//!
//! match response {
//!     LoginResponse::Authenticated(success) => {
//!         let access_token = success.access_token;
//!         let master_password_unlock = success.user_decryption_options.master_password_unlock;
//!     }
//! }
//! # Ok(())
//! # }
//! ```

mod api_key_login;
mod api_key_login_api_request;
mod api_key_login_error;
mod api_key_login_request;

#[cfg(feature = "secrets")]
pub(crate) use api_key_login::send_api_key_login_request;
pub(crate) use api_key_login_api_request::ApiKeyLoginApiRequest;
pub use api_key_login_error::ApiKeyLoginError;
pub use api_key_login_request::ApiKeyLoginRequest;
