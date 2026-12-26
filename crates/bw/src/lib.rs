//! Bitwarden Password Manager SDK for Rust.
//!
//! This crate is the public, semver-stable Rust API of the Password Manager, and also the `bw`
//! command line interface, which is a thin layer over this library.
//!
//! # Stability
//!
//! Everything reachable from this crate's root without the `unstable` feature follows semver:
//! breaking changes only happen in a new major version of `bw`. The stable types are owned by
//! the crates that implement them (for example [`vault`] lives in `bitwarden-vault`) and are
//! re-exported here. The rest of the internal crates are not part of this API.
//!
//! Stable types are `#[non_exhaustive]`, so new fields and enum variants can arrive in minor
//! versions. Create values through their constructors and add a wildcard arm when matching
//! enums.
//!
//! # Deprecation
//!
//! A stable API that is replaced is marked `#[deprecated]` with a pointer to its replacement,
//! keeps working for the rest of the major version, and is implemented as a conversion over the
//! new API. It is removed in the next major version of `bw`.
//!
//! # The `unstable` feature
//!
//! Enabling the `unstable` cargo feature adds the `bw::unstable` module, which re-exports the
//! internal crates, and `Client::unstable()`, which returns the internal client behind a stable
//! [`Client`]. This lets you call an internal API that has no stable equivalent yet, within the
//! same session (same authentication, same keys).
//!
//! **Nothing reached through the `unstable` feature is covered by semver.** It can change or
//! disappear in any release, including patch releases.

mod client;

#[doc(inline)]
pub use bitwarden_vault::stable as vault;
pub use client::Client;

/// Internal crates of the SDK. Not covered by semver; see the [crate documentation](crate).
#[cfg(feature = "unstable")]
pub mod unstable {
    pub use bitwarden_core;
    pub use bitwarden_pm;
    pub use bitwarden_vault;
}
