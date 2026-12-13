//! Upgrades a V1 user key to a V2 user key with a key rotation.
//!
//! The rotation re-wraps the user key for the unlock method of the account: a master password
//! account with the stored master password, a TDE (trusted device encryption) account for each
//! trusted device, and a Key Connector account with the stored Key Connector key. The migration
//! reads the stored data from the local account settings, and runs after any unlock, for example
//! with a PIN.

use bitwarden_core::{
    Client, FlagsClient, FromClient,
    client::FromClientPart,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::KeyStore;
use bitwarden_local_account_settings::{LocalAccountSettingsClient, LocalAccountSettingsClientExt};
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

    // `run` checks with the account data on the server whether the account can be upgraded.
    async fn needs_migration(&self) -> MigrationNeed {
        if !self.flags.get().await.force_upgrade_v2_encryption {
            return MigrationNeed::NotNeeded;
        }

        // A locked client does not hold a user key.
        let user_key_is_v1 = self
            .key_store
            .context()
            .is_v1_symmetric_key(SymmetricKeySlotId::User)
            .unwrap_or(false);
        if !user_key_is_v1 {
            return MigrationNeed::NotNeeded;
        }

        MigrationNeed::Needed
    }

    async fn run(&self) {
        let local_account_settings = self.local_account_settings.get().await.unwrap_or_default();

        match self
            .user_crypto_management
            .upgrade_user_encryption_to_v2(&local_account_settings)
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
            Ok(UserEncryptionV2UpgradeOutcome::UnsupportedUnlockMethod) => {
                info!("Skipped, because the server rejects a key rotation for this account");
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
            Ok(UserEncryptionV2UpgradeOutcome::NeedsMasterPassword) => {
                info!(
                    "Skipped, because the local account settings do not hold the master password"
                );
            }
            Ok(UserEncryptionV2UpgradeOutcome::NeedsKeyConnectorKey) => {
                info!(
                    "Skipped, because the local account settings do not hold the Key Connector key"
                );
            }
            Err(e) => warn!(error = ?e, "Failed to upgrade the user key to V2"),
        }
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::*;
    use crate::scheduler::tests::unlocked_client;

    /// An unlocked client with a V1 user key and the force-upgrade-v2-encryption flag.
    async fn client() -> Client {
        let (client, _) = unlocked_client().await;
        client
            .flags()
            .load([("force-upgrade-v2-encryption".to_string(), true)].into())
            .await;
        client
    }

    #[tokio::test]
    async fn test_needs_migration_with_a_v1_user_key_is_needed() {
        let client = client().await;

        let need = UserEncryptionV2UpgradeMigration::from_client(&client)
            .needs_migration()
            .await;

        assert_eq!(need, MigrationNeed::Needed);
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
