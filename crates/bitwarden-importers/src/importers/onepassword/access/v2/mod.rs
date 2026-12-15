//! The 1Password download used by the staged import (`open_onepassword_account`).
//!
//! The one-step import (`import_onepassword`) runs the code beside this module, unchanged. This
//! module is a deliberate copy of the download path whose decrypted data is overwritten when
//! dropped, and whose sign-in asks for the two-step code again after a bare 400 or 401. Types that
//! differ from the originals carry a `V2` suffix. Sign-in steps that did not change are shared.
//!
//! Both copies stay until the one-step import is retired, then this one becomes the only path.

pub(crate) mod client;
mod kdf;
mod keychain;
mod login;
pub(crate) mod model;
#[cfg(test)]
pub(crate) mod replay;
mod rsa;
mod two_factor;
pub(in crate::importers::onepassword) mod wire;
