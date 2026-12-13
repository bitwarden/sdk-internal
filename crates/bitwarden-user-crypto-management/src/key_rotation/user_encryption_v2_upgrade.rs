//! Upgrades the V1 user key of a master password account to a V2 user key, without user
//! interaction.

use bitwarden_core::key_management::{
    SymmetricKeySlotId, account_cryptographic_state::WrappedAccountCryptographicState,
};
use bitwarden_sensitive_value::{ExposeSensitive as _, MasterPassword};
use thiserror::Error;

use crate::{
    UserCryptoManagementClient,
    key_rotation::{
        RotateUserKeysError,
        data::check_for_old_attachments,
        rotate_user_keys::{KeyRotationMethod, RotateUserKeysRequest, UpgradeTokenAction},
        rotation_context::{ensure_rotates_to_v2, user_key_upgrade},
        sync::sync_current_account_data,
    },
};

/// The result of a user encryption V2 upgrade that ended without an error.
#[derive(Debug, PartialEq, Eq)]
pub enum UserEncryptionV2UpgradeOutcome {
    /// The account has a V2 user key, and this client holds it.
    Upgraded,
    /// This client or the account on the server already has a V2 user key.
    AlreadyUpgraded,
    /// The account was not upgraded, because the user's own ciphers have attachments without an
    /// attachment key.
    HasOldAttachments,
    /// The account was not upgraded, because the rotation needs the user to confirm the public
    /// keys of the emergency access grantees.
    HasEmergencyAccessGrantees,
    /// The account was not upgraded, because the public key encryption key pair is missing,
    /// corrupt, or does not match the public key on the server.
    NeedsKeyPairRegeneration,
}

/// The user encryption V2 upgrade failed.
#[derive(Debug, Error)]
pub enum UserEncryptionV2UpgradeError {
    /// The client is locked.
    #[error("The user key could not be read")]
    UserKey,
    /// The request for the account data failed, or the server returned invalid data.
    #[error("The account data could not be synced")]
    Sync,
    /// The request for the public key failed, or the server returned an invalid public key.
    #[error("The public key encryption key pair could not be checked")]
    KeyPairCheck,
    /// The key rotation failed.
    #[error("The user key could not be rotated")]
    Rotation(#[source] RotateUserKeysError),
}

impl UserCryptoManagementClient {
    /// Upgrades the V1 user key of a master password account to a V2 user key with a key rotation.
    ///
    /// The rotation creates a V2 upgrade token. The other devices of the user stay logged in and
    /// get the V2 user key from the token, and organization administrators upgrade the account
    /// recovery keys from it. This client holds the V2 user key when the upgrade returns.
    pub async fn upgrade_user_encryption_to_v2(
        &self,
        master_password: &MasterPassword,
    ) -> Result<UserEncryptionV2UpgradeOutcome, UserEncryptionV2UpgradeError> {
        let key_store = self.client.internal.get_key_store();

        // A rotation from a V2 user key logs the user out of their other devices.
        let user_key_is_v1 = key_store
            .context()
            .is_v1_symmetric_key(SymmetricKeySlotId::User)
            .map_err(|_| UserEncryptionV2UpgradeError::UserKey)?;
        if !user_key_is_v1 {
            return Ok(UserEncryptionV2UpgradeOutcome::AlreadyUpgraded);
        }

        ensure_rotates_to_v2(key_store, user_key_upgrade(&self.client).await)
            .map_err(UserEncryptionV2UpgradeError::Rotation)?;

        let api_client = &self.client.internal.get_api_configurations().api_client;
        let sync = sync_current_account_data(api_client)
            .await
            .map_err(|_| UserEncryptionV2UpgradeError::Sync)?;

        if matches!(
            sync.wrapped_account_cryptographic_state,
            WrappedAccountCryptographicState::V2 { .. }
        ) {
            return Ok(UserEncryptionV2UpgradeOutcome::AlreadyUpgraded);
        }

        if check_for_old_attachments(&sync.ciphers).is_err() {
            return Ok(UserEncryptionV2UpgradeOutcome::HasOldAttachments);
        }

        if !sync.emergency_access_memberships.is_empty() {
            return Ok(UserEncryptionV2UpgradeOutcome::HasEmergencyAccessGrantees);
        }

        if self
            .should_regenerate_public_key_encryption_key_pair_with_ciphers(&sync.ciphers)
            .await
            .map_err(|_| UserEncryptionV2UpgradeError::KeyPairCheck)?
        {
            return Ok(UserEncryptionV2UpgradeOutcome::NeedsKeyPairRegeneration);
        }

        let request = RotateUserKeysRequest {
            key_rotation_method: KeyRotationMethod::Password {
                // EXPOSE: The key rotation request takes the password as a `String`.
                password: master_password.expose().clone(),
            },
            trusted_emergency_access_public_keys: Vec::new(),
            // The V2 upgrade token replaces the trust in the organization public keys.
            trusted_organization_public_keys: Vec::new(),
            upgrade_token_action: UpgradeTokenAction::CreateIfNeeded,
        };
        // The check above found the key pair valid, so the rotation keeps it.
        let wrapped_account_cryptographic_state = sync.wrapped_account_cryptographic_state.clone();
        self.rotate_user_keys_with_sync(request, wrapped_account_cryptographic_state, sync)
            .await
            .map_err(UserEncryptionV2UpgradeError::Rotation)?;

        Ok(UserEncryptionV2UpgradeOutcome::Upgraded)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitwarden_api_api::apis::ApiClient;
    use bitwarden_core::{Client, ClientBuilder, client::ApiConfigurations};
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::*;
    use crate::UserCryptoManagementClientExt;

    /// A client with the force-upgrade-v2-encryption flag, whose API mock fails any request.
    async fn client_without_requests() -> Client {
        let client = ClientBuilder::new()
            .with_api_configurations(Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(|_| {}),
            )))
            .build();
        client
            .flags()
            .load([("force-upgrade-v2-encryption".to_string(), true)].into())
            .await;
        client
    }

    #[tokio::test]
    async fn test_upgrade_with_a_v2_user_key_is_already_upgraded_without_requests() {
        let client = client_without_requests().await;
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

        let outcome = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&MasterPassword::from("master password"))
            .await
            .expect("the upgrade does not fail");

        assert_eq!(outcome, UserEncryptionV2UpgradeOutcome::AlreadyUpgraded);
    }

    #[tokio::test]
    async fn test_upgrade_of_a_locked_client_fails_without_requests() {
        let client = client_without_requests().await;

        let result = client
            .user_crypto_management()
            .upgrade_user_encryption_to_v2(&MasterPassword::from("master password"))
            .await;

        assert!(matches!(result, Err(UserEncryptionV2UpgradeError::UserKey)));
    }
}
