use bitwarden_local_account_settings::{
    ExpectedLocalAccountSettings, LocalAccountSettingsComparison,
};

/// Client for the local account settings.
#[derive(uniffi::Object)]
pub struct LocalAccountSettingsClient(
    pub(crate) bitwarden_local_account_settings::LocalAccountSettingsClient,
);

#[uniffi::export(async_runtime = "tokio")]
impl LocalAccountSettingsClient {
    /// Compares the stored local account settings with `expected`, for e2e tests. The comparison
    /// returns no stored value.
    pub async fn compare_for_test(
        &self,
        expected: ExpectedLocalAccountSettings,
    ) -> LocalAccountSettingsComparison {
        self.0.compare_for_test(expected).await
    }
}
