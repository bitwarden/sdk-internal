//! The encrypted migrations and the order in which they run.

pub(crate) mod account_recovery_v2_upgrade;
pub(crate) mod user_encryption_v2_upgrade;

use bitwarden_core::{Client, FromClient};

use self::{
    account_recovery_v2_upgrade::AccountRecoveryV2UpgradeMigration,
    user_encryption_v2_upgrade::UserEncryptionV2UpgradeMigration,
};
use crate::runner::DynEncryptedMigration;

/// Every migration, in the order they run.
pub(crate) fn all(client: &Client) -> Vec<Box<dyn DynEncryptedMigration>> {
    vec![
        // First, so that the migrations after it use the V2 user key.
        Box::new(UserEncryptionV2UpgradeMigration::from_client(client)),
        Box::new(AccountRecoveryV2UpgradeMigration::from_client(client)),
    ]
}
