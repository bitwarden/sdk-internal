use bitwarden_local_account_settings_crypto::{
    LocalAccountSettings, SealLocalAccountSettingsError, SealedLocalAccountSettings,
};
use tracing::warn;

use crate::{
    Client,
    key_management::{SymmetricKeySlotId, crypto::InitUserCryptoMethod},
};

/// Records the data of an unlock in the [`LocalAccountSettings`], for the features that need the
/// data after an unlock with another method.
///
/// Runs after the unlock decrypted the user key, so the recorded data is the account's.
pub(crate) async fn record_unlock_in_local_account_settings(
    client: &Client,
    method: &InitUserCryptoMethod,
) -> Result<(), SealLocalAccountSettingsError> {
    match method {
        InitUserCryptoMethod::MasterPasswordUnlock { password, .. } => {
            update_local_account_settings(client, |settings| {
                settings.master_password = Some(password.as_str().into())
            })
            .await
        }
        #[cfg(feature = "wasm")]
        InitUserCryptoMethod::ClientManagedState {} => Ok(()),
        InitUserCryptoMethod::DecryptedKey { .. }
        | InitUserCryptoMethod::Pin { .. }
        | InitUserCryptoMethod::PinState { .. }
        | InitUserCryptoMethod::PinEnvelope { .. }
        | InitUserCryptoMethod::AuthRequest { .. }
        | InitUserCryptoMethod::DeviceKey { .. }
        | InitUserCryptoMethod::KeyConnector { .. }
        | InitUserCryptoMethod::KeyConnectorUrl { .. } => Ok(()),
    }
}

/// Applies `update` to the stored [`LocalAccountSettings`] and stores the result. Starts from the
/// default settings if no settings are stored, or if the stored settings do not unseal with the
/// local user data key.
///
/// Without a registered state bridge, stores nothing.
async fn update_local_account_settings(
    client: &Client,
    update: impl FnOnce(&mut LocalAccountSettings),
) -> Result<(), SealLocalAccountSettingsError> {
    let state_bridge = &client.internal.state_bridge;
    if !state_bridge.is_registered() {
        return Ok(());
    }

    let sealed_settings = state_bridge.get_local_account_settings().await;
    let sealed_settings = {
        let mut ctx = client.internal.get_key_store().context();
        let mut settings = sealed_settings
            .and_then(|sealed_settings| {
                sealed_settings
                    .unseal(SymmetricKeySlotId::LocalUserData, &mut ctx)
                    .inspect_err(|error| {
                        warn!(%error, "Replaced the local account settings with the default settings");
                    })
                    .ok()
            })
            .unwrap_or_default();
        update(&mut settings);
        SealedLocalAccountSettings::seal(settings, SymmetricKeySlotId::LocalUserData, &mut ctx)?
    };
    state_bridge
        .set_local_account_settings(&sealed_settings)
        .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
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

        record_unlock_in_local_account_settings(
            &client,
            &InitUserCryptoMethod::DecryptedKey {
                decrypted_user_key: String::new(),
            },
        )
        .await
        .unwrap();

        assert!(stored_settings(&client).await.is_none());
    }

    #[tokio::test]
    async fn test_update_applies_the_update_to_the_stored_settings() {
        let client = unlocked_client();
        update_local_account_settings(&client, set_master_password)
            .await
            .unwrap();

        update_local_account_settings(&client, |_| {})
            .await
            .unwrap();

        assert_eq!(
            stored_settings(&client).await,
            Some(LocalAccountSettings {
                master_password: Some(MasterPassword::from("master password")),
            })
        );
    }

    #[tokio::test]
    async fn test_update_replaces_settings_that_do_not_unseal_with_the_default_settings() {
        let client = unlocked_client();
        update_local_account_settings(&client, set_master_password)
            .await
            .unwrap();
        set_local_user_data_key(&client);

        update_local_account_settings(&client, |_| {})
            .await
            .unwrap();

        assert_eq!(
            stored_settings(&client).await,
            Some(LocalAccountSettings::default())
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
