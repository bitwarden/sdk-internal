//! Token renewal module.

#[cfg(test)]
pub(crate) mod middleware;
#[cfg(not(test))]
mod middleware;
mod password_manager_token_handler;
#[cfg(feature = "secrets")]
mod secrets_manager_token_handler;
#[cfg(test)]
pub(super) mod test_utils;

pub use password_manager_token_handler::PasswordManagerTokenHandler;
#[cfg(feature = "secrets")]
pub use secrets_manager_token_handler::SecretsManagerTokenHandler;
