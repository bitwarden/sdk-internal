use thiserror::Error;

use super::{
    Item, ItemId,
    lossless::{apply_item, unsupported_fields},
};
use crate::{CipherEditRequest, EditCipherError, GetCipherError};

/// Underlying cause of a failed operation. Its concrete type is not part of the stable API.
pub type ErrorSource = Box<dyn std::error::Error + Send + Sync>;

/// Vault operations of the stable Rust API.
#[derive(Clone)]
pub struct VaultClient {
    pub(super) internal: crate::VaultClient,
}

impl VaultClient {
    /// Wraps the internal vault client. Not part of the stable API.
    #[doc(hidden)]
    pub fn from_internal(internal: crate::VaultClient) -> Self {
        Self { internal }
    }

    /// Returns the item with the given id from the local vault.
    ///
    /// Reads the locally synced vault and does not contact the server.
    pub async fn get_item(&self, id: ItemId) -> Result<Item, GetItemError> {
        match self.internal.ciphers().get(id).await {
            Ok(view) => Ok(Item::from(&view)),
            Err(GetCipherError::ItemNotFound(_)) => Err(GetItemError::NotFound(id)),
            Err(e) => Err(GetItemError::Failed {
                id,
                source: e.into(),
            }),
        }
    }

    /// Replaces the stored item with `item` and saves it to the server.
    ///
    /// Every field of [`Item`] is written, so `item` should be a value read from
    /// [`get_item`](Self::get_item) and then modified. Server-owned data (organization,
    /// collections, permissions, password history and so on) is kept.
    ///
    /// Fails with [`EditItemError::UnsupportedData`] when the stored item holds data that
    /// [`Item`] does not model, such as custom fields, attachments or passkeys, because writing
    /// the full item would erase that data.
    pub async fn edit_item(&self, item: &Item) -> Result<Item, EditItemError> {
        let id = item.id.ok_or(EditItemError::MissingId)?;

        let stored = match self.internal.ciphers().get(id).await {
            Ok(view) => view,
            Err(GetCipherError::ItemNotFound(_)) => return Err(EditItemError::NotFound(id)),
            Err(e) => {
                return Err(EditItemError::Failed {
                    id,
                    source: e.into(),
                });
            }
        };

        let lost = unsupported_fields(&stored);
        if !lost.is_empty() {
            return Err(EditItemError::UnsupportedData {
                id,
                fields: lost.into_iter().map(String::from).collect(),
            });
        }

        let request = CipherEditRequest::try_from(apply_item(item, &stored)).map_err(|e| {
            EditItemError::Failed {
                id,
                source: e.into(),
            }
        })?;

        match self.internal.ciphers().edit(request).await {
            Ok(view) => Ok(Item::from(&view)),
            Err(EditCipherError::ItemNotFound(_)) => Err(EditItemError::NotFound(id)),
            Err(e) => Err(EditItemError::Failed {
                id,
                source: e.into(),
            }),
        }
    }
}

/// Error returned by [`VaultClient::get_item`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum GetItemError {
    /// No item with this id exists in the local vault.
    #[error("item {0} was not found")]
    NotFound(ItemId),
    /// Reading or decrypting the item failed.
    #[error("failed to get item {id}")]
    Failed {
        /// Id of the requested item.
        id: ItemId,
        /// What went wrong.
        #[source]
        source: ErrorSource,
    },
}

/// Error returned by [`VaultClient::edit_item`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum EditItemError {
    /// The item has no id, so it has not been created yet.
    #[error("item has no id; only items that already exist can be edited")]
    MissingId,
    /// No item with this id exists in the local vault.
    #[error("item {0} was not found")]
    NotFound(ItemId),
    /// The stored item holds data that this API version cannot represent, and writing the full
    /// item would erase it.
    #[error(
        "item {id} has data not supported by this API version: {}",
        fields.join(", ")
    )]
    UnsupportedData {
        /// Id of the item.
        id: ItemId,
        /// Names of the fields that would be erased, for example `login.fido2_credentials`.
        fields: Vec<String>,
    },
    /// Reading, encrypting or saving the item failed.
    #[error("failed to edit item {id}")]
    Failed {
        /// Id of the item.
        id: ItemId,
        /// What went wrong.
        #[source]
        source: ErrorSource,
    },
}
