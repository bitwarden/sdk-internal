use bitwarden_local_account_settings_crypto::{
    LocalAccountSettings, SealLocalAccountSettingsError, SealedLocalAccountSettings,
};
use bitwarden_sensitive_value::ExposeSensitive as _;

use crate::{
    Client,
    key_management::{SymmetricKeySlotId, crypto::InitUserCryptoUnlockData},
};

/// Records the data of an unlock in the [`LocalAccountSettings`], for the features that need the
/// data after an unlock with another method.
///
/// Runs after the unlock decrypted the user key, so the recorded data is the account's.
pub(crate) async fn record_unlock_in_local_account_settings(
    client: &Client,
    unlock_data: &InitUserCryptoUnlockData,
) -> Result<(), SealLocalAccountSettingsError> {
    match unlock_data {
        InitUserCryptoUnlockData::MasterPassword(master_password) => {
            update_local_account_settings(client, |settings| {
                // EXPOSE: Copies the master password into the settings, which seal it.
                settings.master_password = Some(master_password.expose().as_str().into())
            })
            .await
        }
        InitUserCryptoUnlockData::KeyConnectorKey(key_connector_key) => {
            update_local_account_settings(client, |settings| {
                settings.key_connector_key = Some(key_connector_key.clone())
            })
            .await
        }
        InitUserCryptoUnlockData::Other => Ok(()),
    }
}

/// Applies `update` to the stored [`LocalAccountSettings`] with
/// [`SealedLocalAccountSettings::reseal`], and stores the result.
///
/// Without a registered state bridge, it does not store the settings.
async fn update_local_account_settings(
    client: &Client,
    update: impl FnOnce(&mut LocalAccountSettings),
) -> Result<(), SealLocalAccountSettingsError> {
    let state_bridge = &client.internal.state_bridge;
    if !state_bridge.is_registered() {
        return Ok(());
    }

    let sealed_settings = state_bridge.get_local_account_settings().await;
    let sealed_settings = SealedLocalAccountSettings::reseal(
        sealed_settings.as_ref(),
        update,
        SymmetricKeySlotId::LocalUserData,
        &mut client.internal.get_key_store().context(),
    )?;
    state_bridge
        .set_local_account_settings(&sealed_settings)
        .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{KeyConnectorKey, SymmetricCryptoKey, SymmetricKeyAlgorithm};
    use bitwarden_sensitive_value::MasterPassword;

    use super::*;
    use crate::key_management::state_bridge::test_support::InMemoryStateBridge;

    fn set_local_user_data_key(client: &Client) {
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
    }

    /// A client with the local user data key and the state bridge.
    fn unlocked_client() -> Client {
        let client = Client::new_test(None);
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        set_local_user_data_key(&client);
        client
    }

    fn set_master_password(settings: &mut LocalAccountSettings) {
        settings.master_password = Some(MasterPassword::from("master password"));
    }

    async fn stored_settings(client: &Client) -> Option<LocalAccountSettings> {
        let sealed_settings = client
            .internal
            .state_bridge
            .get_local_account_settings()
            .await?;
        Some(
            sealed_settings
                .unseal(
                    SymmetricKeySlotId::LocalUserData,
                    &mut client.internal.get_key_store().context(),
                )
                .expect("the settings unseal with the local user data key"),
        )
    }

    #[tokio::test]
    async fn test_record_unlock_with_another_method_stores_nothing() {
        let client = unlocked_client();

        record_unlock_in_local_account_settings(&client, &InitUserCryptoUnlockData::Other)
            .await
            .unwrap();

        assert!(stored_settings(&client).await.is_none());
    }

    #[tokio::test]
    async fn test_record_unlock_with_key_connector_stores_the_key_connector_key() {
        let client = unlocked_client();
        let key_connector_key = KeyConnectorKey::make();

        record_unlock_in_local_account_settings(
            &client,
            &InitUserCryptoUnlockData::KeyConnectorKey(key_connector_key.clone()),
        )
        .await
        .unwrap();

        assert_eq!(
            stored_settings(&client).await,
            Some(LocalAccountSettings {
                master_password: None,
                key_connector_key: Some(key_connector_key),
            })
        );
    }

    #[tokio::test]
    async fn test_update_without_a_state_bridge_does_nothing() {
        let client = Client::new_test(None);
        set_local_user_data_key(&client);

        let result = update_local_account_settings(&client, set_master_password).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_update_without_the_local_user_data_key_fails() {
        let client = Client::new_test(None);
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));

        let result = update_local_account_settings(&client, set_master_password).await;

        assert!(matches!(
            result,
            Err(SealLocalAccountSettingsError::ContentEncryptionKey)
        ));
        assert!(stored_settings(&client).await.is_none());
    }
}
