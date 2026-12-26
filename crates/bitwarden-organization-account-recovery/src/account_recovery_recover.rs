//! Recovering an organization member's account.
//!
//! A user who can manage account recovery can set a member a new master password, turn off their
//! two-step login, or both.

use std::num::NonZeroU32;

use bitwarden_api_api::models::{
    KdfType, OrganizationUserResetPasswordDetailsResponseModel,
    OrganizationUserResetPasswordRequestModel,
};
use bitwarden_core::{
    ApiError, MissingFieldError, OrganizationId,
    key_management::{MasterPasswordError, V2UpgradeToken},
    require,
};
use bitwarden_crypto::{EncString, Kdf};
use bitwarden_error::bitwarden_error;
use bitwarden_organizations::OrganizationUserId;
use thiserror::Error;

use crate::{
    AccountRecoveryAdministratorClient, AccountRecoveryMasterPasswordError,
    AccountRecoveryMasterPasswordRequest,
};

/// Errors returned when recovering a member's account.
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum RecoverAccountError {
    /// The request failed as a whole.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// A required field was missing from the server response, such as the account recovery key
    /// of a member who is not enrolled.
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    /// The member's V2 upgrade token is malformed.
    #[error("The V2 upgrade token is malformed")]
    UpgradeTokenMalformed,
    /// The member's KDF settings are malformed.
    #[error(transparent)]
    MasterPassword(#[from] MasterPasswordError),
    /// The new master password could not be prepared for the member's account.
    #[error(transparent)]
    AccountRecoveryMasterPassword(#[from] AccountRecoveryMasterPasswordError),
}

/// The new master password to set on a member's account.
// Deliberately neither `Debug` nor `Serialize`: it holds the new master password.
#[derive(serde::Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record(input)]
pub struct MasterPasswordReset {
    /// The member's new master password.
    pub new_master_password: String,
    /// The email for the member's account being recovered.
    pub email: String,
}

/// What to reset when recovering a member's account.
// Deliberately neither `Debug` nor `Serialize`: the master password variants hold the new master
// password.
#[derive(serde::Deserialize, Clone)]
#[serde(tag = "type", rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record(input)]
pub enum AccountRecoveryAction {
    /// Set the member a new master password.
    ResetMasterPassword(MasterPasswordReset),
    /// Turn off the member's two-step login.
    ResetTwoFactor,
    /// Set the member a new master password and turn off their two-step login.
    ResetMasterPasswordAndTwoFactor(MasterPasswordReset),
}

impl AccountRecoveryAction {
    /// The new master password to set, if this action sets one.
    fn master_password_reset(&self) -> Option<&MasterPasswordReset> {
        match self {
            Self::ResetMasterPassword(reset) | Self::ResetMasterPasswordAndTwoFactor(reset) => {
                Some(reset)
            }
            Self::ResetTwoFactor => None,
        }
    }

    /// Whether this action turns off the member's two-step login.
    fn resets_two_factor(&self) -> bool {
        matches!(
            self,
            Self::ResetTwoFactor | Self::ResetMasterPasswordAndTwoFactor(_)
        )
    }
}

/// Combines the member's account recovery details from the server with the new master password.
fn master_password_request(
    details: OrganizationUserResetPasswordDetailsResponseModel,
    reset: &MasterPasswordReset,
) -> Result<AccountRecoveryMasterPasswordRequest, RecoverAccountError> {
    let account_recovery_key = require!(details.reset_password_key);
    let v2_upgrade_token = details
        .v2_upgrade_token
        .as_deref()
        .map(V2UpgradeToken::try_from)
        .transpose()
        .map_err(|_| RecoverAccountError::UpgradeTokenMalformed)?;
    // Parsing never fails: a corrupt value fails to unwrap with the organization key instead.
    let wrapped_organization_private_key = EncString::from(require!(details.encrypted_private_key));

    let iterations = require!(details.kdf_iterations);
    let kdf = match require!(details.kdf) {
        KdfType::PBKDF2_SHA256 => Kdf::PBKDF2 {
            iterations: kdf_parse_nonzero_u32(iterations)?,
        },
        KdfType::Argon2id => Kdf::Argon2id {
            iterations: kdf_parse_nonzero_u32(iterations)?,
            memory: kdf_parse_nonzero_u32(require!(details.kdf_memory))?,
            parallelism: kdf_parse_nonzero_u32(require!(details.kdf_parallelism))?,
        },
        KdfType::__Unknown(_) => return Err(MasterPasswordError::KdfMalformed.into()),
    };

    // Servers that predate the salt field use the email-derived salt.
    // TODO: PM-32059 - drop the fallback once the salt is decoupled from the email.
    let salt = details
        .master_password_salt
        .unwrap_or_else(|| reset.email.trim().to_lowercase());

    Ok(AccountRecoveryMasterPasswordRequest {
        wrapped_organization_private_key,
        account_recovery_key,
        v2_upgrade_token,
        kdf,
        salt,
        new_master_password: reset.new_master_password.clone(),
    })
}

#[bitwarden_ffi::wasm_export]
impl AccountRecoveryAdministratorClient {
    /// Recovers a member's account, as a user who can manage account recovery in their
    /// organization.
    ///
    /// The member must be enrolled in account recovery.
    pub async fn recover_account(
        &self,
        organization_id: OrganizationId,
        organization_user_id: OrganizationUserId,
        action: AccountRecoveryAction,
    ) -> Result<(), RecoverAccountError> {
        let api = self.api_configurations.api_client.organization_users_api();

        let mut request = OrganizationUserResetPasswordRequestModel {
            reset_master_password: Some(action.master_password_reset().is_some()),
            reset_two_factor: Some(action.resets_two_factor()),
            // Superseded by the authentication and unlock data, which the clients send instead.
            new_master_password_hash: None,
            key: None,
            authentication_data: None,
            unlock_data: None,
        };

        if let Some(reset) = action.master_password_reset() {
            let details = api
                .get_reset_password_details(
                    organization_user_id.into(),
                    &organization_id.to_string(),
                )
                .await?;
            // TODO: PM-47895 - fold `make_account_recovery_master_password` into this method once
            // clients remove the `AccountRecoverySdk` feature flag and the old code path that calls
            // it directly.
            let master_password = self.make_account_recovery_master_password(
                organization_id,
                master_password_request(details, reset)?,
            )?;

            request.authentication_data =
                Some(Box::new((&master_password.authentication_data).into()));
            request.unlock_data = Some(Box::new((&master_password.unlock_data).into()));
        }

        api.recover_account(
            organization_id.into(),
            organization_user_id.into(),
            Some(request),
        )
        .await?;

        Ok(())
    }
}

fn kdf_parse_nonzero_u32(value: i32) -> Result<NonZeroU32, MasterPasswordError> {
    u32::try_from(value)
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or(MasterPasswordError::KdfMalformed)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use bitwarden_api_api::{apis::ApiClient, models::V2UpgradeTokenResponseModel};
    use bitwarden_core::client::ApiConfigurations;
    use bitwarden_crypto::KeyStore;
    use uuid::Uuid;

    use super::*;

    const NEW_PASSWORD: &str = "new master password";
    const SERVER_SALT: &str = "server-salt";
    const ACCOUNT_RECOVERY_KEY: &str = "account recovery key";
    const WRAPPED_PRIVATE_KEY: &str = "2.pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==|Q6PkuT+KX/axrgN9ubD5Ajk2YNwxQkgs3WJM0S0wtG8=";

    fn reset() -> MasterPasswordReset {
        MasterPasswordReset {
            new_master_password: NEW_PASSWORD.to_string(),
            email: " Member@Example.com ".to_string(),
        }
    }

    /// The details the server returns for an enrolled member with PBKDF2 KDF settings.
    fn details() -> OrganizationUserResetPasswordDetailsResponseModel {
        OrganizationUserResetPasswordDetailsResponseModel {
            object: None,
            organization_user_id: None,
            kdf: Some(KdfType::PBKDF2_SHA256),
            kdf_iterations: Some(600_000),
            kdf_memory: None,
            kdf_parallelism: None,
            master_password_salt: Some(SERVER_SALT.to_string()),
            reset_password_key: Some(ACCOUNT_RECOVERY_KEY.to_string()),
            encrypted_private_key: Some(WRAPPED_PRIVATE_KEY.to_string()),
            is_member_of_other_organizations: None,
            v2_upgrade_token: None,
        }
    }

    #[test]
    fn test_master_password_request_maps_pbkdf2_details_and_the_new_password() {
        let request = master_password_request(details(), &reset()).unwrap();

        assert_eq!(
            request.wrapped_organization_private_key.to_string(),
            WRAPPED_PRIVATE_KEY
        );
        assert_eq!(request.account_recovery_key, ACCOUNT_RECOVERY_KEY);
        assert!(request.v2_upgrade_token.is_none());
        assert_eq!(
            request.kdf,
            Kdf::PBKDF2 {
                iterations: NonZeroU32::new(600_000).unwrap(),
            }
        );
        assert_eq!(request.salt, SERVER_SALT);
        assert_eq!(request.new_master_password, NEW_PASSWORD);
    }

    #[test]
    fn test_master_password_request_maps_argon2id_settings() {
        let details = OrganizationUserResetPasswordDetailsResponseModel {
            kdf: Some(KdfType::Argon2id),
            kdf_iterations: Some(3),
            kdf_memory: Some(64),
            kdf_parallelism: Some(4),
            ..details()
        };

        let request = master_password_request(details, &reset()).unwrap();

        assert_eq!(
            request.kdf,
            Kdf::Argon2id {
                iterations: NonZeroU32::new(3).unwrap(),
                memory: NonZeroU32::new(64).unwrap(),
                parallelism: NonZeroU32::new(4).unwrap(),
            }
        );
    }

    #[test]
    fn test_master_password_request_salts_with_the_normalized_email_without_a_server_salt() {
        let details = OrganizationUserResetPasswordDetailsResponseModel {
            master_password_salt: None,
            ..details()
        };

        let request = master_password_request(details, &reset()).unwrap();

        assert_eq!(request.salt, "member@example.com");
    }

    #[test]
    fn test_master_password_request_with_an_unknown_kdf_fails() {
        let details = OrganizationUserResetPasswordDetailsResponseModel {
            kdf: Some(KdfType::__Unknown(42)),
            ..details()
        };

        let error = master_password_request(details, &reset()).unwrap_err();

        assert!(matches!(
            error,
            RecoverAccountError::MasterPassword(MasterPasswordError::KdfMalformed)
        ));
    }

    #[test]
    fn test_master_password_request_with_a_malformed_upgrade_token_fails() {
        let details = OrganizationUserResetPasswordDetailsResponseModel {
            v2_upgrade_token: Some(Box::new(V2UpgradeTokenResponseModel {
                wrapped_user_key1: None,
                wrapped_user_key2: None,
            })),
            ..details()
        };

        let error = master_password_request(details, &reset()).unwrap_err();

        assert!(matches!(error, RecoverAccountError::UpgradeTokenMalformed));
    }

    #[tokio::test]
    async fn test_reset_two_factor_sends_only_the_flags() {
        let organization_id = OrganizationId::new_v4();
        let organization_user_id = OrganizationUserId::new_v4();
        let posted = Arc::new(Mutex::new(None));

        let recorded = posted.clone();
        let client = AccountRecoveryAdministratorClient {
            // No organization key: resetting two-step login alone must not need one.
            key_store: KeyStore::default(),
            api_configurations: Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(move |mock| {
                    // Nothing is decrypted, so the member's keys are never read.
                    mock.organization_users_api
                        .expect_get_reset_password_details()
                        .never();
                    mock.organization_users_api
                        .expect_recover_account()
                        .once()
                        .withf(move |org_id, id, _| {
                            assert_eq!(*org_id, Uuid::from(organization_id));
                            assert_eq!(*id, Uuid::from(organization_user_id));
                            true
                        })
                        .returning(move |_, _, request| {
                            *recorded.lock().unwrap() = request;
                            Ok(())
                        });
                }),
            )),
        };

        client
            .recover_account(
                organization_id,
                organization_user_id,
                AccountRecoveryAction::ResetTwoFactor,
            )
            .await
            .unwrap();

        assert_eq!(
            posted.lock().unwrap().take().unwrap(),
            OrganizationUserResetPasswordRequestModel {
                reset_master_password: Some(false),
                reset_two_factor: Some(true),
                new_master_password_hash: None,
                key: None,
                authentication_data: None,
                unlock_data: None,
            }
        );
    }
}
