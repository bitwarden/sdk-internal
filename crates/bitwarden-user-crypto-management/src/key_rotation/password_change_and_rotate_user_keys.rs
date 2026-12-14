//! Functionality for rotating user keys, bundled with a password change.
use bitwarden_api_api::models::RotateUserAccountKeysAndDataRequestModel;
use bitwarden_core::key_management::{
    KeySlotIds, MasterPasswordAuthenticationData,
    account_cryptographic_state::WrappedAccountCryptographicState,
};
use bitwarden_crypto::{KeyStore, PublicKey};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::{
    UserCryptoManagementClient,
    key_rotation::{
        RotateUserKeysError,
        crypto::rotate_account_cryptographic_state_to_request_model,
        data::{check_for_old_attachments, reencrypt_data},
        rotate_user_keys::UpgradeTokenAction,
        rotation_context::{UserKeyUpgrade, make_rotation_context, user_key_upgrade},
        sync::{SyncedAccountData, sync_current_account_data},
        unlock::{
            ReencryptCommonUnlockDataInput, ReencryptMasterPasswordChangeAndUnlockInput,
            reencrypt_master_password_change_unlock_data,
        },
    },
};

#[derive(Serialize, Deserialize, Clone)]
#[bitwarden_ffi::wasm_record]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PasswordChangeAndRotateUserKeysRequest {
    pub old_password: String,
    pub password: String,
    pub hint: Option<String>,
    pub trusted_emergency_access_public_keys: Vec<PublicKey>,
    pub trusted_organization_public_keys: Vec<PublicKey>,
}

#[bitwarden_ffi::wasm_export]
impl UserCryptoManagementClient {
    /// Combines a password change and user key rotation into a single request.
    ///
    /// Before rotating, this checks whether the user's public key encryption key pair needs
    /// regeneration and fixes it if necessary. This ensures that key rotation can proceed even
    /// if the existing private key is corrupt.
    ///
    /// A V1 user key stays V1 unless `force-upgrade-v2-encryption` is on.
    pub async fn password_change_and_rotate_user_keys(
        &self,
        request: PasswordChangeAndRotateUserKeysRequest,
    ) -> Result<(), RotateUserKeysError> {
        let api_client = &self.client.internal.get_api_configurations().api_client;
        let key_store = self.client.internal.get_key_store();

        let sync = sync_current_account_data(api_client)
            .await
            .map_err(|_| RotateUserKeysError::Api)?;

        let wrapped_account_cryptographic_state = self
            .regenerate_public_key_encryption_key_pair_if_needed_with_ciphers(&sync.ciphers)
            .await
            .map_err(|_| RotateUserKeysError::Crypto)?
            .unwrap_or_else(|| sync.wrapped_account_cryptographic_state.clone());

        internal_password_change_and_rotate_user_keys(
            key_store,
            api_client,
            request,
            user_key_upgrade(&self.client).await,
            wrapped_account_cryptographic_state,
            sync,
        )
        .await
    }
}

#[bitwarden_logging::instrument(name = "password_change_and_rotate_user_keys", level = "info", err)]
async fn internal_password_change_and_rotate_user_keys(
    key_store: &KeyStore<KeySlotIds>,
    api_client: &bitwarden_api_api::apis::ApiClient,
    request: PasswordChangeAndRotateUserKeysRequest,
    user_key_upgrade: UserKeyUpgrade,
    wrapped_account_cryptographic_state: WrappedAccountCryptographicState,
    sync: SyncedAccountData,
) -> Result<(), RotateUserKeysError> {
    // Fail early if any cipher has old attachments that would become irrecoverable
    check_for_old_attachments(&sync.ciphers)?;

    // Create a separate scope so that the mutable context is not held across the await point
    let post_request = {
        let mut ctx = key_store.context_mut();

        let rotation_context = make_rotation_context(
            &sync,
            request.trusted_organization_public_keys.as_slice(),
            request.trusted_emergency_access_public_keys.as_slice(),
            UpgradeTokenAction::Skip,
            user_key_upgrade,
            &mut ctx,
        )?;

        info!("Rotating account cryptographic state for user key rotation");
        let account_keys_model = rotate_account_cryptographic_state_to_request_model(
            &wrapped_account_cryptographic_state,
            &rotation_context.current_user_key_id,
            &rotation_context.new_user_key_id,
            &mut ctx,
        )
        .map_err(|_| RotateUserKeysError::Crypto)?;

        info!("Re-encrypting account data for user key rotation");
        let account_data_model = reencrypt_data(
            sync.folders.as_slice(),
            sync.ciphers.as_slice(),
            sync.sends.as_slice(),
            rotation_context.current_user_key_id,
            rotation_context.new_user_key_id,
            &mut ctx,
        )
        .map_err(|_| RotateUserKeysError::Crypto)?;

        info!("Re-encrypting account unlock data for user key rotation");
        let (kdf, salt) = sync.kdf_and_salt.ok_or(RotateUserKeysError::Api)?;
        let unlock_data_model = reencrypt_master_password_change_unlock_data(
            ReencryptMasterPasswordChangeAndUnlockInput {
                password: request.password,
                hint: request.hint,
                kdf: kdf.clone(),
                salt: salt.clone(),
                common_unlock_data: ReencryptCommonUnlockDataInput {
                    trusted_devices: sync.trusted_devices,
                    webauthn_credentials: sync.passkeys,
                    trusted_organization_keys: rotation_context.v1_organization_memberships,
                    trusted_emergency_access_keys: rotation_context.v1_emergency_access_memberships,
                },
            },
            rotation_context.current_user_key_id,
            rotation_context.new_user_key_id,
            &mut ctx,
        )
        .map_err(|_| RotateUserKeysError::Crypto)?;

        let old_master_password_authentication_data =
            MasterPasswordAuthenticationData::derive(&request.old_password, &kdf, &salt)
                .map_err(|_| RotateUserKeysError::Crypto)?;

        RotateUserAccountKeysAndDataRequestModel {
            old_master_key_authentication_hash: Some(
                old_master_password_authentication_data
                    .master_password_authentication_hash
                    .to_string(),
            ),
            account_keys: Box::new(account_keys_model),
            account_data: Box::new(account_data_model),
            account_unlock_data: Box::new(unlock_data_model),
            // Only V2 (COSE-encoded) user keys carry a key id; V1 keys omit the fields. The server
            // rejects the rotation if `old_user_key_id` is not the user's current key id.
            old_user_key_id: ctx
                .get_symmetric_key_id(rotation_context.current_user_key_id)
                .map(|id| id.to_string()),
            new_user_key_id: ctx
                .get_symmetric_key_id(rotation_context.new_user_key_id)
                .map(|id| id.to_string()),
        }
    };

    info!("Posting rotated user account keys and data to server");
    api_client
        .accounts_key_management_api()
        .password_change_and_rotate_user_account_keys(Some(post_request))
        .await
        .map_err(|_| RotateUserKeysError::Api)?;
    info!("Successfully rotated user account keys and data");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bitwarden_api_api::apis::ApiClient;
    use bitwarden_core::key_management::{
        KeySlotIds, SymmetricKeySlotId,
        account_cryptographic_state::WrappedAccountCryptographicState,
    };
    use bitwarden_crypto::{Kdf, KeyStore, PublicKeyEncryptionAlgorithm, SymmetricKeyAlgorithm};
    use bitwarden_vault::{Attachment, Cipher, CipherType};
    use chrono::DateTime;

    use super::*;
    use crate::key_rotation::sync::AccountUnlockMethod;

    fn make_test_key_store_and_synced_data() -> (KeyStore<KeySlotIds>, SyncedAccountData) {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let wrapped_private_key = {
            let mut ctx = store.context_mut();
            let user_key = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
            let _ = ctx.persist_symmetric_key(user_key, SymmetricKeySlotId::User);
            let private_key = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
            ctx.wrap_private_key(SymmetricKeySlotId::User, private_key)
                .unwrap()
        };

        let sync = SyncedAccountData {
            wrapped_account_cryptographic_state: WrappedAccountCryptographicState::V1 {
                private_key: wrapped_private_key,
            },
            folders: vec![],
            ciphers: vec![],
            sends: vec![],
            emergency_access_memberships: vec![],
            organization_memberships: vec![],
            trusted_devices: vec![],
            passkeys: vec![],
            kdf_and_salt: Some((
                Kdf::PBKDF2 {
                    iterations: std::num::NonZeroU32::new(600000).unwrap(),
                },
                "test_salt".to_string(),
            )),
            account_unlock_method: AccountUnlockMethod::Tde,
        };

        (store, sync)
    }

    #[tokio::test]
    async fn test_password_change_and_rotate_user_keys_missing_kdf_returns_api_error() {
        let (key_store, mut sync) = make_test_key_store_and_synced_data();
        sync.kdf_and_salt = None;

        let api_client = ApiClient::new_mocked(|mock| {
            mock.accounts_key_management_api
                .expect_password_change_and_rotate_user_account_keys()
                .never();
        });

        let result = internal_password_change_and_rotate_user_keys(
            &key_store,
            &api_client,
            PasswordChangeAndRotateUserKeysRequest {
                old_password: "old_password".to_string(),
                password: "new_password".to_string(),
                hint: None,
                trusted_organization_public_keys: vec![],
                trusted_emergency_access_public_keys: vec![],
            },
            UserKeyUpgrade::UpgradeToV2,
            sync.wrapped_account_cryptographic_state.clone(),
            sync,
        )
        .await;

        assert!(matches!(result, Err(RotateUserKeysError::Api)));
        if let ApiClient::Mock(mut mock) = api_client {
            mock.accounts_key_management_api.checkpoint();
        }
    }

    #[tokio::test]
    async fn test_password_change_and_rotate_user_keys_success() {
        let (key_store, sync) = make_test_key_store_and_synced_data();
        let api_client = ApiClient::new_mocked(|mock| {
            mock.accounts_key_management_api
                .expect_password_change_and_rotate_user_account_keys()
                .once()
                .returning(|_| Ok(()));
        });

        let result = internal_password_change_and_rotate_user_keys(
            &key_store,
            &api_client,
            PasswordChangeAndRotateUserKeysRequest {
                old_password: "old_password".to_string(),
                password: "new_password".to_string(),
                hint: None,
                trusted_organization_public_keys: vec![],
                trusted_emergency_access_public_keys: vec![],
            },
            UserKeyUpgrade::UpgradeToV2,
            sync.wrapped_account_cryptographic_state.clone(),
            sync,
        )
        .await;

        assert!(result.is_ok());
        if let ApiClient::Mock(mut mock) = api_client {
            mock.accounts_key_management_api.checkpoint();
        }
    }

    #[tokio::test]
    async fn test_password_change_and_rotate_user_keys_post_api_failure_returns_api_error() {
        let (key_store, sync) = make_test_key_store_and_synced_data();
        let api_client = ApiClient::new_mocked(|mock| {
            mock.accounts_key_management_api
                .expect_password_change_and_rotate_user_account_keys()
                .once()
                .returning(|_| {
                    Err(serde_json::Error::io(std::io::Error::other("API error")).into())
                });
        });

        let result = internal_password_change_and_rotate_user_keys(
            &key_store,
            &api_client,
            PasswordChangeAndRotateUserKeysRequest {
                old_password: "old_password".to_string(),
                password: "new_password".to_string(),
                hint: None,
                trusted_organization_public_keys: vec![],
                trusted_emergency_access_public_keys: vec![],
            },
            UserKeyUpgrade::UpgradeToV2,
            sync.wrapped_account_cryptographic_state.clone(),
            sync,
        )
        .await;

        assert!(matches!(result, Err(RotateUserKeysError::Api)));
        if let ApiClient::Mock(mut mock) = api_client {
            mock.accounts_key_management_api.checkpoint();
        }
    }

    #[tokio::test]
    async fn test_password_change_and_rotate_old_attachments_returns_error() {
        let (key_store, mut sync) = make_test_key_store_and_synced_data();
        let enc_string = "2.STIyTrfDZN/JXNDN9zNEMw==|NDLum8BHZpPNYhJo9ggSkg==|UCsCLlBO3QzdPwvMAWs2VVwuE6xwOx/vxOooPObqnEw=";

        // Add a cipher with an old attachment (key is None)
        sync.ciphers = vec![Cipher {
            partial_data: None,
            id: None,
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            r#type: CipherType::Login,
            login: None,
            identity: None,
            card: None,
            secure_note: None,
            ssh_key: None,
            bank_account: None,
            drivers_license: None,
            passport: None,
            favorite: false,
            reprompt: Default::default(),
            organization_use_totp: false,
            edit: false,
            permissions: None,
            view_password: false,
            name: Some(enc_string.parse().unwrap()),
            revision_date: DateTime::from_str("2024-01-01T00:00:00Z").unwrap(),
            archived_date: None,
            creation_date: DateTime::from_str("2024-01-01T00:00:00Z").unwrap(),
            attachments: Some(vec![Attachment {
                id: None,
                url: None,
                size: None,
                size_name: None,
                file_name: None,
                key: None, // Old attachment - no per-attachment key
            }]),
            fields: None,
            key: None,
            notes: None,
            local_data: None,
            password_history: None,
            deleted_date: None,
            data: None,
        }];

        let api_client = ApiClient::new_mocked(|mock| {
            // Rotation API should never be called
            mock.accounts_key_management_api
                .expect_password_change_and_rotate_user_account_keys()
                .never();
        });

        let result = internal_password_change_and_rotate_user_keys(
            &key_store,
            &api_client,
            PasswordChangeAndRotateUserKeysRequest {
                old_password: "old_password".to_string(),
                password: "new_password".to_string(),
                hint: None,
                trusted_organization_public_keys: vec![],
                trusted_emergency_access_public_keys: vec![],
            },
            UserKeyUpgrade::UpgradeToV2,
            sync.wrapped_account_cryptographic_state.clone(),
            sync,
        )
        .await;

        assert!(matches!(result, Err(RotateUserKeysError::OldAttachments)));
        if let ApiClient::Mock(mut mock) = api_client {
            mock.accounts_key_management_api.checkpoint();
        }
    }

    /// Rotates the V1 test account with the given upgrade and returns the posted request.
    async fn rotate_v1_account(
        user_key_upgrade: UserKeyUpgrade,
    ) -> RotateUserAccountKeysAndDataRequestModel {
        let (key_store, sync) = make_test_key_store_and_synced_data();
        let posted = std::sync::Arc::new(std::sync::Mutex::new(None));
        let posted_clone = posted.clone();
        let api_client = ApiClient::new_mocked(move |mock| {
            mock.accounts_key_management_api
                .expect_password_change_and_rotate_user_account_keys()
                .once()
                .returning(move |req| {
                    *posted_clone.lock().unwrap() = req;
                    Ok(())
                });
        });

        internal_password_change_and_rotate_user_keys(
            &key_store,
            &api_client,
            PasswordChangeAndRotateUserKeysRequest {
                old_password: "old_password".to_string(),
                password: "new_password".to_string(),
                hint: None,
                trusted_organization_public_keys: vec![],
                trusted_emergency_access_public_keys: vec![],
            },
            user_key_upgrade,
            sync.wrapped_account_cryptographic_state.clone(),
            sync,
        )
        .await
        .expect("rotation should succeed");

        posted
            .lock()
            .unwrap()
            .take()
            .expect("request body should be present")
    }

    #[tokio::test]
    async fn test_password_change_and_rotate_v1_keep_version_stays_v1() {
        let req = rotate_v1_account(UserKeyUpgrade::KeepVersion).await;

        assert!(
            req.account_keys.signature_key_pair.is_none(),
            "a V1 to V1 rotation has no signature key pair"
        );
        assert!(req.account_keys.security_state.is_none());
    }

    #[tokio::test]
    async fn test_password_change_and_rotate_v1_upgrade_to_v2_becomes_v2() {
        let req = rotate_v1_account(UserKeyUpgrade::UpgradeToV2).await;

        assert!(req.account_keys.signature_key_pair.is_some());
        assert!(req.account_keys.security_state.is_some());
    }
}
