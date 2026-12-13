//! Upgrades the V1 user key of a master password account to a V2 user key.
//!
//! The upgrade is a key rotation that needs the master password. The migration reads it from the
//! local account settings, so the upgrade also runs after an unlock with another method.

use bitwarden_core::{
    Client, FlagsClient, FromClient,
    client::FromClientPart,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::KeyStore;
use bitwarden_local_account_settings::{LocalAccountSettingsClient, LocalAccountSettingsClientExt};
use bitwarden_sensitive_value::MasterPassword;
use bitwarden_user_crypto_management::{
    UserCryptoManagementClient, UserCryptoManagementClientExt, UserEncryptionV2UpgradeOutcome,
};
use tracing::{info, warn};

use crate::migration::{EncryptedMigration, MigrationNeed};

pub(crate) struct UserEncryptionV2UpgradeMigration {
    flags: FlagsClient,
    key_store: KeyStore<KeySlotIds>,
    local_account_settings: LocalAccountSettingsClient,
    user_crypto_management: UserCryptoManagementClient,
}

impl FromClient for UserEncryptionV2UpgradeMigration {
    fn from_client(client: &Client) -> Self {
        Self {
            flags: client.flags(),
            key_store: client.get_part(),
            local_account_settings: client.local_account_settings(),
            user_crypto_management: client.user_crypto_management(),
        }
    }
}

impl EncryptedMigration for UserEncryptionV2UpgradeMigration {
    const NAME: &'static str = "user_encryption_v2_upgrade";

    async fn needs_migration(&self) -> MigrationNeed {
        if !self.flags.get().await.force_upgrade_v2_encryption {
            return MigrationNeed::NotNeeded;
        }

        // A locked client has no user key to upgrade.
        let user_key_is_v1 = self
            .key_store
            .context()
            .is_v1_symmetric_key(SymmetricKeySlotId::User)
            .unwrap_or(false);
        if !user_key_is_v1 {
            return MigrationNeed::NotNeeded;
        }

        if self.master_password().await.is_none() {
            return MigrationNeed::NeedsMasterPassword;
        }

        MigrationNeed::Needed
    }

    async fn run(&self) {
        let Some(master_password) = self.master_password().await else {
            warn!("Skipped, because the local account settings no longer hold the master password");
            return;
        };

        match self
            .user_crypto_management
            .upgrade_user_encryption_to_v2(&master_password)
            .await
        {
            Ok(UserEncryptionV2UpgradeOutcome::Upgraded) => info!("Upgraded the user key to V2"),
            Ok(UserEncryptionV2UpgradeOutcome::AlreadyUpgraded) => {
                info!("Skipped, because the user key is already a V2 user key");
            }
            Ok(UserEncryptionV2UpgradeOutcome::HasOldAttachments) => {
                info!("Skipped, because the vault has attachments without an attachment key");
            }
            Ok(UserEncryptionV2UpgradeOutcome::HasEmergencyAccessGrantees) => {
                info!("Skipped, because the account has emergency access grantees");
            }
            Ok(UserEncryptionV2UpgradeOutcome::NeedsKeyPairRegeneration) => {
                info!("Skipped, because the public key encryption key pair needs regeneration");
            }
            Ok(UserEncryptionV2UpgradeOutcome::MasterPasswordOutdated) => {
                info!(
                    "Skipped, because the stored master password does not unlock the account on \
                     the server"
                );
                // The next run then reports that the migration needs the master password.
                if let Err(e) = self
                    .local_account_settings
                    .update(|settings| settings.master_password = None)
                    .await
                {
                    warn!(error = ?e, "Failed to clear the outdated master password");
                }
            }
            Err(e) => warn!(error = ?e, "Failed to upgrade the user key to V2"),
        }
    }
}

impl UserEncryptionV2UpgradeMigration {
    async fn master_password(&self) -> Option<MasterPassword> {
        self.local_account_settings.get().await?.master_password
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::*;
    use crate::scheduler::tests::unlocked_client_with_state_bridge;

    /// An unlocked client with a V1 user key, the force-upgrade-v2-encryption flag, and the master
    /// password in the local account settings.
    async fn client() -> Client {
        let (client, _) = unlocked_client_with_state_bridge().await;
        client
            .flags()
            .load([("force-upgrade-v2-encryption".to_string(), true)].into())
            .await;
        client
            .local_account_settings()
            .update(|settings| {
                settings.master_password = Some(MasterPassword::from("master password"))
            })
            .await
            .expect("the local user data key is in the context");
        client
    }

    #[tokio::test]
    async fn test_needs_migration_with_a_v1_user_key_and_a_stored_master_password_is_needed() {
        let client = client().await;

        let need = UserEncryptionV2UpgradeMigration::from_client(&client)
            .needs_migration()
            .await;

        assert_eq!(need, MigrationNeed::Needed);
    }

    #[tokio::test]
    async fn test_needs_migration_without_a_stored_master_password_needs_the_master_password() {
        let client = client().await;
        client
            .local_account_settings()
            .update(|settings| settings.master_password = None)
            .await
            .expect("the local user data key is in the context");

        let need = UserEncryptionV2UpgradeMigration::from_client(&client)
            .needs_migration()
            .await;

        assert_eq!(need, MigrationNeed::NeedsMasterPassword);
    }

    #[tokio::test]
    async fn test_needs_migration_without_the_force_upgrade_v2_encryption_flag_is_not_needed() {
        let client = client().await;
        client
            .flags()
            .load([("force-upgrade-v2-encryption".to_string(), false)].into())
            .await;

        let need = UserEncryptionV2UpgradeMigration::from_client(&client)
            .needs_migration()
            .await;

        assert_eq!(need, MigrationNeed::NotNeeded);
    }

    #[tokio::test]
    async fn test_needs_migration_with_a_v2_user_key_is_not_needed() {
        let client = client().await;
        #[allow(deprecated)]
        client
            .internal
            .get_key_store()
            .context_mut()
            .set_symmetric_key(
                SymmetricKeySlotId::User,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XChaCha20Poly1305),
            )
            .expect("the context is mutable");

        let need = UserEncryptionV2UpgradeMigration::from_client(&client)
            .needs_migration()
            .await;

        assert_eq!(need, MigrationNeed::NotNeeded);
    }

    #[tokio::test]
    async fn test_needs_migration_of_a_locked_client_is_not_needed() {
        let client = Client::new(None);
        client
            .flags()
            .load([("force-upgrade-v2-encryption".to_string(), true)].into())
            .await;

        let need = UserEncryptionV2UpgradeMigration::from_client(&client)
            .needs_migration()
            .await;

        assert_eq!(need, MigrationNeed::NotNeeded);
    }
}
