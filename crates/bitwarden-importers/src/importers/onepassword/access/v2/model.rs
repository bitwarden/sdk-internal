//! What the staged import's download yields. Copies of the types of the same names in
//! `access/model.rs` (without the `V2`), made to overwrite their contents when dropped. The skipped
//! vault and item types and the item category are shared: they are part of the public API.

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::wire::{VaultItemDetailsV2, VaultItemOverviewV2};
use crate::importers::onepassword::access::model::{ItemCategory, SkippedItem, SkippedVault};

/// Everything recovered from an account, including source data that could not be read.
///
/// The decrypted items are overwritten when it is dropped. What could not be read carries no item
/// content, only ids, categories and at most a title.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DownloadedAccountV2 {
    /// Vaults that were opened, possibly with individual skipped items.
    pub vaults: Vec<VaultV2>,
    /// Vaults that could not be opened.
    #[zeroize(skip)]
    pub skipped_vaults: Vec<SkippedVault>,
}

/// A decrypted vault with its items.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultV2 {
    /// The vault's 1Password uuid. The import goes by name.
    #[allow(dead_code)]
    pub id: String,
    /// The vault's display name.
    pub name: String,
    /// Every item in the vault except the trashed ones.
    pub items: Vec<ItemV2>,
    /// Non-trashed items whose encrypted payloads could not be read.
    #[zeroize(skip)]
    pub skipped_items: Vec<SkippedItem>,
}

/// A decrypted item: its identity plus both payloads exactly as 1Password sends them.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ItemV2 {
    /// The item's 1Password uuid. The server assigns imported ciphers their own.
    #[allow(dead_code)]
    pub id: String,
    /// The item's category, derived from its template id.
    #[zeroize(skip)]
    pub category: ItemCategory,
    /// The decrypted `encOverview`: title, websites, tags.
    pub overview: VaultItemOverviewV2,
    /// The decrypted `encDetails`: login fields, sections, note.
    pub details: VaultItemDetailsV2,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item() -> ItemV2 {
        ItemV2 {
            id: "item-id".into(),
            category: ItemCategory::Login,
            overview: serde_json::from_str(r#"{"title":"Bank","url":"https://bank.example"}"#)
                .expect("an overview"),
            details: serde_json::from_str(r#"{"notesPlain":"note","password":"hunter2"}"#)
                .expect("details"),
        }
    }

    #[test]
    fn an_item_is_emptied() {
        let mut item = item();

        item.zeroize();

        assert!(item.id.is_empty());
        assert!(item.overview.title.is_none());
        assert!(item.details.password.is_none());
        assert!(item.details.note.is_none());
    }

    #[test]
    fn an_account_is_emptied_down_to_its_items() {
        let mut account = DownloadedAccountV2 {
            vaults: vec![VaultV2 {
                id: "vault-id".into(),
                name: "Personal".into(),
                items: vec![item()],
                skipped_items: vec![],
            }],
            skipped_vaults: vec![],
        };

        account.zeroize();

        assert!(account.vaults.is_empty());
    }
}
