//! Stable Rust API for the vault.
//!
//! This module is the vault's part of the public, semver-stable Rust SDK, which the `bw` crate
//! re-exports. It is a binding target next to WASM and UniFFI: the types here wrap the internal
//! vault types and only expose what this crate is ready to keep stable.
//!
//! Rules for this module:
//! - Every public type is `#[non_exhaustive]` (or has private fields) and has a constructor where
//!   callers need to create values, so fields and variants can be added in minor versions.
//! - Internal types like [`CipherView`](crate::CipherView) are wrapped, never re-exported. Only
//!   small leaf types whose fields are private, like ids, are re-exported as they are.
//! - No key material is exposed.
//! - No UniFFI or WASM derives: mobile and web use the internal API.

mod client;
mod item;
mod lossless;

pub use client::{EditItemError, ErrorSource, GetItemError, VaultClient};
pub use item::{Item, ItemId, ItemKind, Login, LoginUri, UriMatchType};

pub use crate::FolderId;

#[cfg(test)]
mod tests;
