use bitwarden_crypto::{BitwardenLegacyKeyBytes, KeyConnectorKey};
use bitwarden_encoding::B64;
use bitwarden_sensitive_value::MasterPassword;
use serde::{Deserialize, Serialize};

use crate::LocalAccountSettingsClient;

/// The values that a test expects in the local account settings.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record(input)]
pub struct ExpectedLocalAccountSettings {
    /// The expected master password.
    pub master_password: Option<String>,
    /// The expected Key Connector key.
    pub key_connector_key: Option<B64>,
}

/// How a value in the local account settings compares with the expected value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[bitwarden_ffi::wasm_record]
pub enum LocalAccountSettingComparison {
    /// The settings do not hold the value.
    Absent,
    /// The settings hold the expected value.
    Matches,
    /// The settings hold another value than the expected one.
    Differs,
}

/// How the local account settings compare with [`ExpectedLocalAccountSettings`].
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct LocalAccountSettingsComparison {
    /// How the stored master password compares with the expected one.
    pub master_password: LocalAccountSettingComparison,
    /// How the stored Key Connector key compares with the expected one.
    pub key_connector_key: LocalAccountSettingComparison,
}

fn compare<T: PartialEq>(stored: Option<T>, expected: Option<T>) -> LocalAccountSettingComparison {
    match stored {
        None => LocalAccountSettingComparison::Absent,
        Some(stored) if Some(&stored) == expected.as_ref() => {
            LocalAccountSettingComparison::Matches
        }
        Some(_) => LocalAccountSettingComparison::Differs,
    }
}

#[bitwarden_ffi::wasm_export]
impl LocalAccountSettingsClient {
    /// Compares the stored local account settings with `expected`, for e2e tests. The comparison
    /// returns no stored value.
    ///
    /// A locked client reports every value as absent. As in [`Self::get`], settings that do not
    /// unseal are cleared and reported as absent.
    pub async fn compare_for_test(
        &self,
        expected: ExpectedLocalAccountSettings,
    ) -> LocalAccountSettingsComparison {
        let settings = self.get().await.unwrap_or_default();

        // An expected Key Connector key that is not a Key Connector key differs from any stored
        // key.
        let expected_key_connector_key = expected.key_connector_key.and_then(|key| {
            KeyConnectorKey::try_from(&BitwardenLegacyKeyBytes::from(key.as_bytes())).ok()
        });

        LocalAccountSettingsComparison {
            master_password: compare(
                settings.master_password,
                expected.master_password.map(MasterPassword::from),
            ),
            key_connector_key: compare(settings.key_connector_key, expected_key_connector_key),
        }
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::{
        Client,
        key_management::{SymmetricKeySlotId, state_bridge::test_support::InMemoryStateBridge},
    };
    use bitwarden_crypto::{KeyConnectorKey, SymmetricCryptoKey, SymmetricKeyAlgorithm};
    use bitwarden_sensitive_value::MasterPassword;

    use super::*;
    use crate::LocalAccountSettingsClientExt as _;

    /// A client with the local user data key and the state bridge.
    fn unlocked_client() -> Client {
        let client = Client::new(None);
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        #[expect(deprecated)]
        client
            .internal
            .get_key_store()
            .context_mut()
            .set_symmetric_key(
                SymmetricKeySlotId::LocalUserData,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            )
            .expect("the context is mutable");
        client
    }

    #[tokio::test]
    async fn test_compare_for_test_without_stored_settings_reports_absent_values() {
        let client = unlocked_client();

        let comparison = client
            .local_account_settings()
            .compare_for_test(ExpectedLocalAccountSettings {
                master_password: Some("master password".to_string()),
                key_connector_key: Some(B64::from(KeyConnectorKey::make())),
            })
            .await;

        assert_eq!(
            comparison,
            LocalAccountSettingsComparison {
                master_password: LocalAccountSettingComparison::Absent,
                key_connector_key: LocalAccountSettingComparison::Absent,
            }
        );
    }

    #[tokio::test]
    async fn test_compare_for_test_with_stored_settings_reports_matching_and_differing_values() {
        let client = unlocked_client();
        client
            .local_account_settings()
            .update(|settings| {
                settings.master_password = Some(MasterPassword::from("master password"));
                settings.key_connector_key = Some(KeyConnectorKey::make());
            })
            .await
            .expect("the local user data key is in the context");

        let comparison = client
            .local_account_settings()
            .compare_for_test(ExpectedLocalAccountSettings {
                master_password: Some("master password".to_string()),
                key_connector_key: Some(B64::from(KeyConnectorKey::make())),
            })
            .await;

        assert_eq!(
            comparison,
            LocalAccountSettingsComparison {
                master_password: LocalAccountSettingComparison::Matches,
                key_connector_key: LocalAccountSettingComparison::Differs,
            }
        );
    }
}
