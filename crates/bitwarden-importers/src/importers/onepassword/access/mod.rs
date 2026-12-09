//! Read access to a 1Password account: log in with the master password and Secret Key, then
//! download and decrypt every accessible vault into a native 1Password model.
//!
//! A port of the OnePassword module in Bitwarden's C# `password-manager-access` library. See
//! `README.md` for the porting notes and open questions.

mod account_key;
mod client;
pub use client::Client;
mod credentials;
pub use credentials::{Credentials, SsoCredentials};
mod device;
mod error;
pub use error::OnePasswordError;
mod identity;
mod kdf;
mod keychain;
mod login;
pub use login::SignInMethods;
mod mac;
pub mod model;
mod opdata;
#[cfg(test)]
pub(in crate::importers::onepassword) mod replay;
mod rest;
mod rsa;
mod session;
mod sign_in;
pub use sign_in::{SignInAddress, SignInDomain};
mod srp;
mod sso;
pub use sso::ui::{
    EnrollmentStatus, SsoEnrollmentContext, SsoEnrollmentResult, SsoLoginResult, SsoUi,
    VerificationCodeResult,
};
mod two_factor;
pub use two_factor::{TotpResult, TwoFactorUi};
pub(crate) mod v2;
pub mod wire;
