use std::sync::Arc;

use bitwarden_core::{
    Client, FromClient,
    key_management::{UnlockHandler, crypto::InitUserCryptoMethod},
};
use bitwarden_local_account_settings::LocalAccountSettingsClientExt;
use bitwarden_sensitive_value::MasterPassword;
use tracing::warn;

use crate::scheduler;

/// Schedules the background encrypted migrations of the account.
pub struct EncryptedMigratorClient {
    // The whole client, because each run creates the migrations again from the client.
    client: Client,
}

impl FromClient for EncryptedMigratorClient {
    fn from_client(client: &Client) -> Self {
        Self {
            client: client.clone(),
        }
    }
}

impl EncryptedMigratorClient {
    /// Schedules the background migrations of the client's user after a short delay, replacing a
    /// scheduled run that has not started.
    ///
    /// A trigger during a run, for example a sync that the server pushes before the run ends,
    /// schedules one more run after the run ends.
    pub fn trigger_background_migrations(&self) {
        scheduler::trigger(&self.client);
    }
}

/// Sets up the encrypted migrator of the client, which runs the migrations of the client's user
/// after each unlock and sync of the client.
///
/// The first call builds the process-wide scheduler, which keeps the runs of a user from
/// overlapping when the host has more than one client for the user.
pub fn setup_encrypted_migrator(client: &Client) {
    scheduler::set_up_default();
    client.register_unlock_handler(Arc::new(EncryptedMigratorUnlockHandler));
}

/// Schedules the background migrations after an unlock. Stores the master password of an unlock
/// with the master password in the local account settings, for the migrations that need it.
///
/// A client that the host disabled local unlock migrations on, for example the popup client next
/// to the background client, and `reinit_user_crypto` do not schedule a run.
struct EncryptedMigratorUnlockHandler;

#[async_trait::async_trait]
impl UnlockHandler for EncryptedMigratorUnlockHandler {
    async fn on_unlock(&self, client: &Client, method: Option<&InitUserCryptoMethod>) {
        let Some(method) = method else {
            return;
        };
        let schedules_run = client.internal.perform_local_unlock_migrations();
        // The handler runs only after the master password decrypted the user key, so the stored
        // master password is the account's master password.
        if let InitUserCryptoMethod::MasterPasswordUnlock { password, .. } = method {
            // The state bridge is not `Send` on WASM, so a task stores the master password. The
            // task schedules the run after the store, so that the run finds the master password.
            let client = client.clone();
            let master_password = MasterPassword::from(password.as_str());
            bitwarden_threading::spawn(async move {
                let stored = client
                    .local_account_settings()
                    .update(|settings| settings.master_password = Some(master_password))
                    .await;
                if let Err(error) = stored {
                    warn!(%error, "The master password could not be stored");
                }
                if schedules_run {
                    client.encrypted_migrator().trigger_background_migrations();
                }
            });
        } else if schedules_run {
            client.encrypted_migrator().trigger_background_migrations();
        }
    }
}

/// Extension trait that exposes [`EncryptedMigratorClient`] on [`Client`].
pub trait EncryptedMigratorClientExt {
    /// Returns an [`EncryptedMigratorClient`].
    fn encrypted_migrator(&self) -> EncryptedMigratorClient;
}

impl EncryptedMigratorClientExt for Client {
    fn encrypted_migrator(&self) -> EncryptedMigratorClient {
        EncryptedMigratorClient::from_client(self)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitwarden_core::key_management::{MasterPasswordUnlockData, SymmetricKeySlotId};
    use bitwarden_crypto::Kdf;

    use super::*;
    use crate::scheduler::tests::{
        is_scheduled, lock_process_wide_scheduler, unlocked_client,
        unlocked_client_with_state_bridge,
    };

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_on_unlock_with_an_unlock_method_schedules_a_run() {
        let _lock = lock_process_wide_scheduler().await;
        let (client, user_id) = unlocked_client().await;
        setup_encrypted_migrator(&client);

        EncryptedMigratorUnlockHandler
            .on_unlock(
                &client,
                Some(&InitUserCryptoMethod::DecryptedKey {
                    decrypted_user_key: String::new(),
                }),
            )
            .await;

        assert!(is_scheduled(user_id));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_on_unlock_from_reinit_user_crypto_schedules_nothing() {
        let _lock = lock_process_wide_scheduler().await;
        let (client, user_id) = unlocked_client().await;
        setup_encrypted_migrator(&client);

        EncryptedMigratorUnlockHandler
            .on_unlock(&client, None)
            .await;

        assert!(!is_scheduled(user_id));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_on_unlock_with_local_unlock_migrations_disabled_schedules_nothing() {
        let _lock = lock_process_wide_scheduler().await;
        let (client, user_id) = unlocked_client().await;
        setup_encrypted_migrator(&client);
        client.crypto().disable_local_unlock_migrations();

        EncryptedMigratorUnlockHandler
            .on_unlock(
                &client,
                Some(&InitUserCryptoMethod::DecryptedKey {
                    decrypted_user_key: String::new(),
                }),
            )
            .await;

        assert!(!is_scheduled(user_id));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_on_unlock_with_the_master_password_stores_it_and_schedules_a_run() {
        let _lock = lock_process_wide_scheduler().await;
        let (client, user_id) = unlocked_client_with_state_bridge().await;
        setup_encrypted_migrator(&client);
        let master_password_unlock = MasterPasswordUnlockData::derive(
            "master password",
            &Kdf::default_pbkdf2(),
            "test@bitwarden.com",
            SymmetricKeySlotId::User,
            &client.internal.get_key_store().context(),
        )
        .expect("the user key is in the context");

        EncryptedMigratorUnlockHandler
            .on_unlock(
                &client,
                Some(&InitUserCryptoMethod::MasterPasswordUnlock {
                    password: "master password".to_string(),
                    master_password_unlock,
                }),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(1)).await;

        let settings = client
            .local_account_settings()
            .get()
            .await
            .expect("the settings are stored");
        assert_eq!(
            settings.master_password,
            Some(MasterPassword::from("master password"))
        );
        assert!(is_scheduled(user_id));
    }
}
