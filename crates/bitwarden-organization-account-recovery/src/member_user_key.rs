//! Recovering the member's user key from the account recovery key and, when present, the V2
//! upgrade token.
//!
//! The account recovery key does not always hold the member's current user key. After a V1 to V2
//! upgrade, it still holds the V1 user key, and the server also returns the V2 upgrade token of the
//! membership until an admin re-encapsulates the account recovery key (see
//! [`crate::AccountRecoveryV2UpgradeError`]). The token unwraps the V2 user key from the V1 one:
//!
//! ```text
//! OrganizationPrivateKey -> AccountRecovery -> V1 user key
//! V1 user key            -> V2UpgradeToken  -> V2 user key
//! ```

use bitwarden_core::key_management::{KeySlotIds, SymmetricKeySlotId, V2UpgradeToken};
use bitwarden_crypto::KeyStoreContext;
use bitwarden_organization_crypto::{
    account_recovery::{AccountRecovery, AccountRecoveryUnsealError},
    organization_private_key::OrganizationPrivateKey,
};
use thiserror::Error;

/// Errors that stop the member's user key from being recovered.
#[derive(Debug, Error)]
pub(crate) enum MemberUserKeyError {
    /// The account recovery key was encapsulated to a different organization key pair, or is
    /// corrupted.
    #[error(
        "The account recovery key could not be decapsulated with the organization's private key"
    )]
    AccountRecoveryKeyDecapsulationFailed,
    /// The organization's private key is not in the key store context.
    #[error("The organization's private key does not exist in the key store context")]
    OrganizationPrivateKeyNotInContext,
    /// The upgrade token was created with a V1 user key other than the one in the account recovery
    /// key, holds a wrapped user key in no known format, or was tampered with.
    #[error("The upgrade token could not be unwrapped with the member's V1 user key")]
    UpgradeTokenUnwrapFailed,
}

/// Opens the member's user key from the account recovery key and, when the membership has an
/// upgrade token, unwraps the V2 user key with it. Returns the id of the V2 user key in the context
/// when an upgrade token is passed, and otherwise the id of the user key that the account recovery
/// key holds.
pub(crate) fn unseal_member_user_key(
    account_recovery: &AccountRecovery,
    upgrade_token: Option<&V2UpgradeToken>,
    organization_private_key: &OrganizationPrivateKey<KeySlotIds>,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<SymmetricKeySlotId, MemberUserKeyError> {
    let user_key = account_recovery
        .unseal_member_user_key(organization_private_key, ctx)
        .map_err(|error| match error {
            AccountRecoveryUnsealError::DecapsulationFailed => {
                MemberUserKeyError::AccountRecoveryKeyDecapsulationFailed
            }
            AccountRecoveryUnsealError::PrivateKeyNotInContext => {
                MemberUserKeyError::OrganizationPrivateKeyNotInContext
            }
        })?;

    let Some(upgrade_token) = upgrade_token else {
        return Ok(user_key);
    };

    // Unwrapping cross-validates both halves of the token, so a tampered token fails here.
    upgrade_token
        .unwrap_v2(user_key, ctx)
        .map_err(|_| MemberUserKeyError::UpgradeTokenUnwrapFailed)
}
