//! Output of the Node/TypeScript `bw` CLI for vault objects.
//!
//! The JSON the TypeScript CLI prints is a user contract that scripts depend on. It is a legacy
//! API: frozen at the switch to the Rust CLI and removed in a later major version. This module
//! reproduces it byte for byte from frozen DTOs; library types are never serialized directly.
//!
//! # Rules
//!
//! - **Reads** build the DTOs from the internal vault types (`bitwarden_vault::CipherView`),
//!   because the legacy shape holds details the stable `bw::vault` API deliberately does not expose
//!   (URI match details, attachments, password history, view-password redaction and so on). This
//!   module is the only place in the vault commands that touches the internal API; output that is
//!   not legacy-compatible goes through the stable API.
//! - **Writes** (`bw create`, `bw edit`) must go through the stable `bw::vault` API, so that the
//!   lossless rule protects data the stable API cannot represent. A write path never builds a
//!   `CipherView` itself.
//!
//! # Byte compatibility
//!
//! The snapshot tests compare the output against JSON produced by the TypeScript CLI's own
//! `CipherResponse` for the same input. See `snapshots/README.md` for how to regenerate them.

use bitwarden_pm::PasswordManagerClient;
use bitwarden_vault::{CipherId, GetCipherError};
use color_eyre::eyre::{Result, WrapErr as _, eyre};

mod item;

pub(crate) use item::ItemResponse;

/// Reads the item with the given id from the local vault and returns it in the TypeScript CLI
/// shape.
pub(crate) async fn get_item(client: &PasswordManagerClient, id: &str) -> Result<ItemResponse> {
    let id: CipherId = id
        .parse()
        .wrap_err_with(|| format!("item id `{id}` is not a valid id"))?;
    let view = match client.vault().ciphers().get(id).await {
        Ok(view) => view,
        Err(GetCipherError::ItemNotFound(_)) => return Err(eyre!("Not found.")),
        Err(e) => return Err(e).wrap_err_with(|| format!("failed to get item {id}")),
    };
    ItemResponse::try_from(&view).wrap_err_with(|| format!("failed to render item {id}"))
}

#[cfg(test)]
mod tests;
