//! A 1Password account that has been signed in to and downloaded, waiting for a destination.

use crate::{
    CipherTypeCount,
    importers::onepassword::access::model::{SkippedItem, SkippedVault},
    pipeline::{self, ParsedImport},
};

/// A 1Password account that has been signed in to, downloaded, decrypted and converted, waiting for
/// the destination to be chosen.
///
/// Returned by [`crate::ImporterClient::open_onepassword_account`] and its single sign-on
/// counterpart, and consumed by [`crate::ImporterClient::submit_onepassword_account`]. The vault
/// data stays inside the SDK: the accessors report only what could not be imported and how many
/// items of each type were converted.
///
/// It holds no client and no 1Password session; signing in is finished when it is returned. The
/// converted items stay in memory until the account is submitted or released. In JavaScript, call
/// `free()` (or use `using`) on one that is not submitted.
#[bitwarden_ffi::wasm_object]
pub struct OnePasswordAccount {
    parsed: ParsedImport,
    skipped_vaults: Vec<SkippedVault>,
    skipped_items: Vec<SkippedItem>,
}

impl OnePasswordAccount {
    pub(crate) fn new(
        parsed: ParsedImport,
        skipped_vaults: Vec<SkippedVault>,
        skipped_items: Vec<SkippedItem>,
    ) -> Self {
        Self {
            parsed,
            skipped_vaults,
            skipped_items,
        }
    }

    /// Splits the account into what is submitted and what could not be imported.
    pub(crate) fn into_parts(self) -> (ParsedImport, Vec<SkippedVault>, Vec<SkippedItem>) {
        (self.parsed, self.skipped_vaults, self.skipped_items)
    }
}

#[bitwarden_ffi::wasm_export]
impl OnePasswordAccount {
    /// Vaults the account could not open, with the reason for each.
    pub fn skipped_vaults(&self) -> Vec<SkippedVault> {
        self.skipped_vaults
            .iter()
            .map(|vault| SkippedVault {
                id: vault.id.clone(),
                item_count: vault.item_count,
                reason: vault.reason,
            })
            .collect()
    }

    /// Items that could not be read from the vaults that opened, with the reason for each.
    pub fn skipped_items(&self) -> Vec<SkippedItem> {
        self.skipped_items
            .iter()
            .map(|item| SkippedItem {
                id: item.id.clone(),
                name: item.name.clone(),
                category: item.category.clone(),
                reason: item.reason,
            })
            .collect()
    }

    /// How many items of each Bitwarden type the account converted to, before any type a
    /// destination restricts is dropped on submit.
    pub fn item_counts(&self) -> Vec<CipherTypeCount> {
        pipeline::count_by_type(&self.parsed.ciphers)
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use bitwarden_core::Client;

    use super::*;
    use crate::{
        Credentials, ImportError, ImportOptions, OnePasswordTotpResult, OnePasswordTwoFactorUi,
        SignInAddress, SignInDomain,
        import::{converted, open_onepassword_account, submit_onepassword_account},
        importers::onepassword::access::{
            model::{ItemCategory, SkippedReason},
            v2::replay::download_captured_account,
        },
    };

    fn skipped_vault() -> SkippedVault {
        SkippedVault {
            id: "vault-it-could-not-open".into(),
            item_count: Some(2),
            reason: SkippedReason::NoAccess,
        }
    }

    fn skipped_item() -> SkippedItem {
        SkippedItem {
            id: "item-it-could-not-read".into(),
            name: Some("Old router".into()),
            category: ItemCategory::Login,
            reason: SkippedReason::Unsupported,
        }
    }

    fn options() -> ImportOptions {
        ImportOptions {
            organization_id: None,
            target_folder: None,
            target_collection: None,
            restricted_types: vec![],
        }
    }

    #[tokio::test]
    async fn counts_every_converted_item_by_type() {
        let account = converted(download_captured_account().await);

        let counted: u32 = account.item_counts().iter().map(|count| count.count).sum();
        let (parsed, _, _) = account.into_parts();

        assert!(counted > 0);
        assert_eq!(counted as usize, parsed.ciphers.len());
    }

    #[tokio::test]
    async fn keeps_what_could_not_be_imported_out_of_the_converted_items() {
        let mut downloaded = download_captured_account().await;
        let converted_without_skips = converted(download_captured_account().await)
            .item_counts()
            .iter()
            .map(|count| count.count)
            .sum::<u32>();
        downloaded.skipped_vaults.push(skipped_vault());
        downloaded.vaults[0].skipped_items.push(skipped_item());

        let account = converted(downloaded);

        assert_eq!(account.skipped_vaults().len(), 1);
        assert_eq!(account.skipped_vaults()[0].id, "vault-it-could-not-open");
        assert_eq!(account.skipped_items().len(), 1);
        assert_eq!(account.skipped_items()[0].id, "item-it-could-not-read");
        let counted: u32 = account.item_counts().iter().map(|count| count.count).sum();
        assert_eq!(counted, converted_without_skips);
    }

    #[tokio::test]
    async fn reading_the_accessors_leaves_the_account_whole() {
        let account = converted(download_captured_account().await);

        let first = account.item_counts();
        let _ = account.skipped_vaults();
        let _ = account.skipped_items();

        assert_eq!(account.item_counts().len(), first.len());
        let (parsed, _, _) = account.into_parts();
        assert!(!parsed.ciphers.is_empty());
    }

    #[tokio::test]
    async fn submitting_needs_a_signed_in_client_and_consumes_the_account() {
        let account = converted(download_captured_account().await);
        let client = Client::new(None);

        let result = submit_onepassword_account(&client, account, options()).await;

        assert!(matches!(result, Err(ImportError::NotAuthenticated(_))));
    }

    struct NoCode;

    #[async_trait]
    impl OnePasswordTwoFactorUi for NoCode {
        async fn provide_totp(&self, _attempt: u32) -> OnePasswordTotpResult {
            OnePasswordTotpResult::Cancel
        }
    }

    /// An import runs the sign-in on a task of its own, so opening an account must be `Send`.
    #[test]
    fn opening_an_account_can_run_on_another_thread() {
        fn assert_send<T: Send>(_: &T) {}

        let client = Client::new(None);
        let credentials = Credentials {
            username: "user@example.com".into(),
            password: "password".into(),
            account_key: "A3-RTN9SA-DY9445Y5FF96X6E7B5GPFA95R9".into(),
            sign_in_address: SignInAddress {
                subdomain: "acme".into(),
                domain: SignInDomain::Global,
            },
        };

        assert_send(&open_onepassword_account(&client, credentials, &NoCode));
    }
}
