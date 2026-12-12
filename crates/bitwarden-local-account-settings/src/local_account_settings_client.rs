use bitwarden_core::{
    Client,
    client::{FromClient, FromClientPart},
    key_management::{KeySlotIds, SymmetricKeySlotId, state_bridge::StateBridgeClient},
};
use bitwarden_crypto::KeyStore;
use bitwarden_local_account_settings_crypto::{
    LocalAccountSettings, SealLocalAccountSettingsError, SealedLocalAccountSettings,
};
use tracing::warn;

/// Reads and writes the [`LocalAccountSettings`] of the client's user, sealed with the local user
/// data key.
///
/// Without a registered state bridge, the client reads no settings and writes nothing.
pub struct LocalAccountSettingsClient {
    state_bridge: StateBridgeClient,
    key_store: KeyStore<KeySlotIds>,
}

impl FromClient for LocalAccountSettingsClient {
    fn from_client(client: &Client) -> Self {
        Self {
            state_bridge: client.km_state_bridge(),
            key_store: client.get_part(),
        }
    }
}

impl LocalAccountSettingsClient {
    /// Returns the stored settings, or `None` if no settings are stored or the client is locked.
    ///
    /// Clears stored settings that do not unseal with the local user data key, so that the next
    /// [`LocalAccountSettingsClient::update`] starts from the default settings.
    pub async fn get(&self) -> Option<LocalAccountSettings> {
        if !self.state_bridge.is_bridge_registered()
            || !self
                .key_store
                .context()
                .has_symmetric_key(SymmetricKeySlotId::LocalUserData)
        {
            return None;
        }

        let sealed_settings = self.state_bridge.get_local_account_settings().await?;
        let settings = {
            let mut ctx = self.key_store.context();
            sealed_settings.unseal(SymmetricKeySlotId::LocalUserData, &mut ctx)
        };
        match settings {
            Ok(settings) => Some(settings),
            Err(error) => {
                warn!(%error, "Cleared the local account settings");
                self.state_bridge.clear_local_account_settings().await;
                None
            }
        }
    }

    /// Applies `update` to the stored settings, or to the default settings if none are stored, and
    /// stores the result.
    ///
    /// The update reads and then writes the settings. Of two updates at the same time, the later
    /// write wins.
    pub async fn update(
        &self,
        update: impl FnOnce(&mut LocalAccountSettings),
    ) -> Result<(), SealLocalAccountSettingsError> {
        if !self.state_bridge.is_bridge_registered() {
            return Ok(());
        }

        let mut settings = self.get().await.unwrap_or_default();
        update(&mut settings);
        let sealed_settings = {
            let mut ctx = self.key_store.context();
            SealedLocalAccountSettings::seal(settings, SymmetricKeySlotId::LocalUserData, &mut ctx)?
        };
        self.state_bridge
            .set_local_account_settings(&sealed_settings)
            .await;
        Ok(())
    }
}

/// Extension trait that exposes [`LocalAccountSettingsClient`] on [`Client`].
pub trait LocalAccountSettingsClientExt {
    /// Returns a [`LocalAccountSettingsClient`].
    fn local_account_settings(&self) -> LocalAccountSettingsClient;
}

impl LocalAccountSettingsClientExt for Client {
    fn local_account_settings(&self) -> LocalAccountSettingsClient {
        LocalAccountSettingsClient::from_client(self)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::key_management::state_bridge::test_support::InMemoryStateBridge;
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
    use bitwarden_sensitive_value::MasterPassword;

    use super::*;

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
        let client = Client::new(None);
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
        set_local_user_data_key(&client);
        client
    }

    fn set_master_password(settings: &mut LocalAccountSettings) {
        settings.master_password = Some(MasterPassword::from("master password"));
    }

    fn settings_with_master_password() -> LocalAccountSettings {
        LocalAccountSettings {
            master_password: Some(MasterPassword::from("master password")),
        }
    }

    #[tokio::test]
    async fn test_get_after_update_returns_the_updated_settings() {
        let client = unlocked_client();

        client
            .local_account_settings()
            .update(set_master_password)
            .await
            .unwrap();

        assert_eq!(
            client.local_account_settings().get().await,
            Some(settings_with_master_password())
        );
    }

    #[tokio::test]
    async fn test_update_applies_the_update_to_the_stored_settings() {
        let client = unlocked_client();
        client
            .local_account_settings()
            .update(set_master_password)
            .await
            .unwrap();

        client
            .local_account_settings()
            .update(|_| {})
            .await
            .unwrap();

        assert_eq!(
            client.local_account_settings().get().await,
            Some(settings_with_master_password())
        );
    }

    #[tokio::test]
    async fn test_get_without_stored_settings_returns_none() {
        let client = unlocked_client();

        assert_eq!(client.local_account_settings().get().await, None);
    }

    #[tokio::test]
    async fn test_get_with_settings_sealed_with_another_key_returns_none_and_clears_the_settings() {
        let client = unlocked_client();
        client
            .local_account_settings()
            .update(set_master_password)
            .await
            .unwrap();
        set_local_user_data_key(&client);

        let settings = client.local_account_settings().get().await;

        assert_eq!(settings, None);
        assert!(
            client
                .km_state_bridge()
                .get_local_account_settings()
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_update_without_the_local_user_data_key_fails() {
        let client = Client::new(None);
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));

        let result = client
            .local_account_settings()
            .update(set_master_password)
            .await;

        assert!(matches!(
            result,
            Err(SealLocalAccountSettingsError::ContentEncryptionKey)
        ));
    }

    #[tokio::test]
    async fn test_update_and_get_without_a_state_bridge_store_nothing() {
        let client = Client::new(None);
        set_local_user_data_key(&client);

        client
            .local_account_settings()
            .update(set_master_password)
            .await
            .unwrap();

        assert_eq!(client.local_account_settings().get().await, None);
    }

    #[tokio::test]
    async fn test_get_without_the_local_user_data_key_returns_none_and_keeps_the_settings() {
        let client = unlocked_client();
        client
            .local_account_settings()
            .update(set_master_password)
            .await
            .unwrap();
        client.internal.get_key_store().clear();

        let settings = client.local_account_settings().get().await;

        assert_eq!(settings, None);
        assert!(
            client
                .km_state_bridge()
                .get_local_account_settings()
                .await
                .is_some()
        );
    }
}
