//! Recovering a member's account as an admin of their organization.
//!
//! A member enrolled in account recovery left the organization a copy of their user key,
//! encapsulated to the organization's public key (see
//! [`AccountRecoveryMemberClient::enroll_in_account_recovery`](crate::AccountRecoveryMemberClient::enroll_in_account_recovery)). An owner or admin opens it
//! to set the member a new master password:
//!
//! ```text
//! Organization key         -> wrapped organization private key -> OrganizationPrivateKey
//! OrganizationPrivateKey   -> AccountRecovery                  -> member's user key
//! Member's V1 user key     -> V2UpgradeToken (if returned)     -> member's V2 user key
//! New master password      +  member's KDF settings and salt   -> new unlock and authentication data
//! ```
//!
//! The account recovery key does not always hold the member's current user key. A member who
//! upgraded to user encryption V2 after enrolling still has their V1 user key in it, and the server
//! returns the membership's V2 upgrade token alongside it. The token opens the V2 user key, which
//! is the one the new master password must wrap: wrapping the V1 user key would leave the member
//! unable to unlock their vault (see [`crate::unseal_member_user_key`]).
//!
//! Every key in that chain is unwrapped into a local slot of a key store context that is dropped
//! before the request is sent. The member's user key never leaves the SDK: only the new master
//! password unlock data, which wraps it with a key derived from the new password, reaches the
//! server.
//!
//! Resetting two-step login alone needs none of this. The server clears the member's two-step
//! login providers on its own, so the request carries only the reset flags.

use std::num::NonZeroU32;

use bitwarden_api_api::models::{
    KdfType, OrganizationUserResetPasswordDetailsResponseModel,
    OrganizationUserResetPasswordRequestModel,
};
use bitwarden_core::{
    ApiError, MissingFieldError, OrganizationId,
    key_management::{
        MasterPasswordAuthenticationData, MasterPasswordError, MasterPasswordUnlockData,
        SymmetricKeySlotId, V2UpgradeToken,
    },
    require,
};
use bitwarden_crypto::{EncString, Kdf};
use bitwarden_error::bitwarden_error;
use bitwarden_organization_crypto::{
    account_recovery::{AccountRecovery, AccountRecoveryParseError, AccountRecoveryUnsealError},
    organization_private_key::{OrganizationPrivateKey, OrganizationPrivateKeyUnwrapError},
};
use bitwarden_organizations::OrganizationUserId;
use thiserror::Error;
use uuid::Uuid;

use crate::{
    AccountRecoveryAdministratorClient,
    member_user_key::{MemberUserKeyError, unseal_member_user_key},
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
    /// The organization key is not in the key store, so the organization's private key cannot be
    /// unwrapped.
    #[error("The organization key is not available")]
    OrganizationKeyMissing,
    /// The organization's private key from the server could not be unwrapped with the
    /// organization key, because it is corrupt or was wrapped with a different organization key.
    #[error(transparent)]
    OrganizationPrivateKeyUnwrap(#[from] OrganizationPrivateKeyUnwrapError),
    /// The member's account recovery key from the server is in no known format.
    #[error(transparent)]
    AccountRecoveryParse(#[from] AccountRecoveryParseError),
    /// The member's account recovery key could not be opened with the organization's private key,
    /// because it is corrupt or was encapsulated to a different organization key pair.
    #[error(transparent)]
    AccountRecoveryUnseal(#[from] AccountRecoveryUnsealError),
    /// The membership's V2 upgrade token from the server is missing a wrapped key, or holds one in
    /// no known format.
    #[error("The V2 upgrade token is malformed")]
    UpgradeTokenMalformed,
    /// The membership's V2 upgrade token could not be unwrapped with the V1 user key in the
    /// account recovery key, because it was made with another V1 user key or was tampered with.
    #[error("The upgrade token could not be unwrapped with the member's V1 user key")]
    UpgradeTokenUnwrapFailed,
    /// The member's KDF settings are malformed, or deriving the new master password data failed.
    #[error(transparent)]
    MasterPassword(#[from] MasterPasswordError),
}

/// The new master password an admin sets on a member's account.
///
/// Deliberately neither `Debug` nor `Serialize`: it holds the new master password.
#[derive(serde::Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record(input)]
pub struct MasterPasswordReset {
    /// The member's new master password.
    pub new_master_password: String,
    /// The email for the member's account being recovered.
    ///
    /// Used as the salt only when the server does not return the member's salt.
    pub email: String,
}

/// What an admin resets when recovering a member's account.
///
/// Deliberately neither `Debug` nor `Serialize`: the master password variants hold the new master
/// password.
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

/// The member's account recovery details, parsed.
struct AccountRecoveryDetails {
    /// The member's user key, encapsulated to the organization's public key.
    account_recovery: AccountRecovery,
    /// The membership's V2 upgrade token. Returned only while `account_recovery` holds the V1 user
    /// key of a member who upgraded to user encryption V2.
    v2_upgrade_token: Option<V2UpgradeToken>,
    /// The organization's private key, wrapped with the organization key.
    wrapped_organization_private_key: EncString,
    kdf: Kdf,
    /// `None` on servers that predate the salt field.
    salt: Option<String>,
}

impl TryFrom<OrganizationUserResetPasswordDetailsResponseModel> for AccountRecoveryDetails {
    type Error = RecoverAccountError;

    fn try_from(
        response: OrganizationUserResetPasswordDetailsResponseModel,
    ) -> Result<Self, Self::Error> {
        let account_recovery = require!(response.reset_password_key).parse()?;
        let v2_upgrade_token = response
            .v2_upgrade_token
            .as_deref()
            .map(V2UpgradeToken::try_from)
            .transpose()
            .map_err(|_| RecoverAccountError::UpgradeTokenMalformed)?;
        // Parsing never fails: a corrupt value fails to unwrap with the organization key instead.
        let wrapped_organization_private_key =
            EncString::from(require!(response.encrypted_private_key));

        let iterations = require!(response.kdf_iterations);
        let kdf = match require!(response.kdf) {
            KdfType::PBKDF2_SHA256 => Kdf::PBKDF2 {
                iterations: kdf_parse_nonzero_u32(iterations)?,
            },
            KdfType::Argon2id => Kdf::Argon2id {
                iterations: kdf_parse_nonzero_u32(iterations)?,
                memory: kdf_parse_nonzero_u32(require!(response.kdf_memory))?,
                parallelism: kdf_parse_nonzero_u32(require!(response.kdf_parallelism))?,
            },
            KdfType::__Unknown(_) => return Err(MasterPasswordError::KdfMalformed.into()),
        };

        Ok(Self {
            account_recovery,
            v2_upgrade_token,
            wrapped_organization_private_key,
            kdf,
            salt: response.master_password_salt,
        })
    }
}

#[bitwarden_ffi::wasm_export]
impl AccountRecoveryAdministratorClient {
    /// Recovers a member's account, as an owner or admin of their organization.
    ///
    /// When `action` sets a new master password, the member's user key is opened from their
    /// account recovery key with the organization's private key, and from the membership's V2
    /// upgrade token when the server returns one, and wrapped with a key derived
    /// from the new password and the member's KDF settings and salt. The key store must hold the
    /// organization key, which unwraps the organization's private key. The member's user key is
    /// never returned, and only the new unlock and authentication data are sent to the server.
    ///
    /// When `action` only resets two-step login, the key store is not used.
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
            // Checked before any request, so an admin without the organization key learns why
            // rather than seeing the private key fail to unwrap.
            if !self
                .key_store
                .context()
                .has_symmetric_key(SymmetricKeySlotId::Organization(organization_id))
            {
                return Err(RecoverAccountError::OrganizationKeyMissing);
            }

            let response = api
                .get_reset_password_details(
                    organization_user_id.into(),
                    &Uuid::from(organization_id).to_string(),
                )
                .await?;
            let details = AccountRecoveryDetails::try_from(response)?;

            // Servers that predate the salt field use the email-derived salt.
            // TODO: PM-32059 - drop the fallback once the salt is decoupled from the email.
            let salt = details
                .salt
                .unwrap_or_else(|| reset.email.trim().to_lowercase());

            // The key store context is not `Send`, so it is confined to this synchronous scope.
            // The organization's private key and the member's user key live only in its local
            // slots, and are dropped with it before the request is sent.
            let (authentication_data, unlock_data) = {
                let mut ctx = self.key_store.context();

                let organization_private_key =
                    OrganizationPrivateKey::unwrap_with_organization_key(
                        SymmetricKeySlotId::Organization(organization_id),
                        &details.wrapped_organization_private_key,
                        &mut ctx,
                    )?;
                // With an upgrade token, this is the V2 user key it holds, not the V1 user key in
                // the account recovery key.
                let member_user_key = unseal_member_user_key(
                    &details.account_recovery,
                    details.v2_upgrade_token.as_ref(),
                    &organization_private_key,
                    &mut ctx,
                )
                .map_err(|error| match error {
                    MemberUserKeyError::AccountRecoveryKeyDecapsulationFailed => {
                        AccountRecoveryUnsealError::DecapsulationFailed.into()
                    }
                    MemberUserKeyError::OrganizationPrivateKeyNotInContext => {
                        AccountRecoveryUnsealError::PrivateKeyNotInContext.into()
                    }
                    MemberUserKeyError::UpgradeTokenUnwrapFailed => {
                        RecoverAccountError::UpgradeTokenUnwrapFailed
                    }
                })?;

                let authentication_data = MasterPasswordAuthenticationData::derive(
                    &reset.new_master_password,
                    &details.kdf,
                    &salt,
                )?;
                let unlock_data = MasterPasswordUnlockData::derive(
                    &reset.new_master_password,
                    &details.kdf,
                    &salt,
                    member_user_key,
                    &ctx,
                )?;

                (authentication_data, unlock_data)
            };

            request.authentication_data = Some(Box::new((&authentication_data).into()));
            request.unlock_data = Some(Box::new((&unlock_data).into()));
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

    use bitwarden_api_api::{
        apis::{ApiClient, ApiClientMock},
        models::{
            KdfRequestModel, KdfType, OrganizationPublicKeyResponseModel,
            V2UpgradeTokenResponseModel,
        },
    };
    use bitwarden_core::{
        Client, UserId,
        client::ApiConfigurations,
        key_management::{
            KeySlotIds, create_test_crypto_with_user_and_org_key, create_test_crypto_with_user_key,
        },
    };
    use bitwarden_crypto::{
        KeyStore, PublicKey, PublicKeyEncryptionAlgorithm, SymmetricCryptoKey,
        SymmetricKeyAlgorithm,
    };
    use bitwarden_encoding::B64;

    use super::*;
    use crate::{
        AccountRecoveryEnrollmentTrust, AccountRecoveryEnrollmentVerification,
        AccountRecoveryMemberClient,
    };

    const NEW_PASSWORD: &str = "new master password";
    const MEMBER_EMAIL: &str = " Member@Example.com ";
    const SERVER_SALT: &str = "server-salt";
    /// The lowest PBKDF2 iteration count the SDK accepts, to keep the derivations fast.
    const PBKDF2_ITERATIONS: i32 = 5_000;
    const MEMBER_USER_ID: &str = "b1f1e1c0-1f1b-4c4a-9f1a-1a1b1c1d1e1f";

    /// The organization's key pair, with the private key wrapped by the organization key that the
    /// admin's key store holds.
    struct TestOrganization {
        organization_id: OrganizationId,
        organization_key: SymmetricCryptoKey,
        wrapped_private_key: String,
        public_key: PublicKey,
    }

    impl TestOrganization {
        fn new() -> Self {
            let organization_id = OrganizationId::new_v4();
            let organization_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
            let key_store = admin_key_store(organization_id, &organization_key);

            let (wrapped_private_key, public_key) = {
                let mut ctx = key_store.context();
                let private_key = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
                (
                    ctx.wrap_private_key(
                        SymmetricKeySlotId::Organization(organization_id),
                        private_key,
                    )
                    .unwrap()
                    .to_string(),
                    ctx.get_public_key(private_key).unwrap(),
                )
            };

            Self {
                organization_id,
                organization_key,
                wrapped_private_key,
                public_key,
            }
        }

        /// An admin's client, holding the organization key, with the given API mock.
        fn admin(
            &self,
            configure: impl FnOnce(&mut ApiClientMock),
        ) -> AccountRecoveryAdministratorClient {
            client(
                admin_key_store(self.organization_id, &self.organization_key),
                configure,
            )
        }

        /// The account recovery key a member enrolled with: their user key encapsulated to the
        /// organization's public key.
        fn account_recovery_key(&self, member: &KeyStore<KeySlotIds>) -> String {
            let ctx = member.context();
            String::from(
                &AccountRecovery::make_untrusted(SymmetricKeySlotId::User, &self.public_key, &ctx)
                    .unwrap(),
            )
        }

        /// The details the server returns for a member enrolled with `account_recovery_key`.
        fn details(
            &self,
            account_recovery_key: Option<String>,
        ) -> OrganizationUserResetPasswordDetailsResponseModel {
            OrganizationUserResetPasswordDetailsResponseModel {
                object: None,
                organization_user_id: None,
                kdf: Some(KdfType::PBKDF2_SHA256),
                kdf_iterations: Some(PBKDF2_ITERATIONS),
                kdf_memory: None,
                kdf_parallelism: None,
                master_password_salt: Some(SERVER_SALT.to_string()),
                reset_password_key: account_recovery_key,
                encrypted_private_key: Some(self.wrapped_private_key.clone()),
                is_member_of_other_organizations: None,
                v2_upgrade_token: None,
            }
        }
    }

    fn admin_key_store(
        organization_id: OrganizationId,
        organization_key: &SymmetricCryptoKey,
    ) -> KeyStore<KeySlotIds> {
        create_test_crypto_with_user_and_org_key(
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            organization_id,
            organization_key.clone(),
        )
    }

    /// A member's key store, holding their user key.
    fn member_key_store() -> KeyStore<KeySlotIds> {
        create_test_crypto_with_user_key(SymmetricCryptoKey::make(
            SymmetricKeyAlgorithm::Aes256CbcHmac,
        ))
    }

    /// A member who upgraded to user encryption V2 after enrolling: the key store holding their V1
    /// user key, the one holding their V2 user key, and the membership's V2 upgrade token that
    /// wraps each with the other, as the server returns it.
    fn upgraded_member() -> (
        KeyStore<KeySlotIds>,
        KeyStore<KeySlotIds>,
        V2UpgradeTokenResponseModel,
    ) {
        let v1 = member_key_store();
        let v2_user_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
        let v2 = create_test_crypto_with_user_key(v2_user_key.clone());

        let token = {
            let mut ctx = v1.context();
            let v2_slot = ctx.add_local_symmetric_key(v2_user_key);
            V2UpgradeToken::create::<KeySlotIds>(SymmetricKeySlotId::User, v2_slot, &ctx).unwrap()
        };

        (v1, v2, upgrade_token_response(&token))
    }

    fn upgrade_token_response(token: &V2UpgradeToken) -> V2UpgradeTokenResponseModel {
        V2UpgradeTokenResponseModel {
            wrapped_user_key1: Some(token.wrapped_user_key_1.to_string()),
            wrapped_user_key2: Some(token.wrapped_user_key_2.to_string()),
        }
    }

    fn client(
        key_store: KeyStore<KeySlotIds>,
        configure: impl FnOnce(&mut ApiClientMock),
    ) -> AccountRecoveryAdministratorClient {
        AccountRecoveryAdministratorClient {
            key_store,
            api_configurations: Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(configure),
            )),
        }
    }

    fn pbkdf2() -> Kdf {
        Kdf::PBKDF2 {
            iterations: NonZeroU32::new(PBKDF2_ITERATIONS as u32).unwrap(),
        }
    }

    fn reset() -> MasterPasswordReset {
        MasterPasswordReset {
            new_master_password: NEW_PASSWORD.to_string(),
            email: MEMBER_EMAIL.to_string(),
        }
    }

    /// Mocks the details endpoint to return `details` once, and records the recovery request.
    fn serve(
        mock: &mut ApiClientMock,
        details: OrganizationUserResetPasswordDetailsResponseModel,
        posted: Arc<Mutex<Option<OrganizationUserResetPasswordRequestModel>>>,
    ) {
        mock.organization_users_api
            .expect_get_reset_password_details()
            .once()
            .returning(move |_, _| Ok(details.clone()));
        mock.organization_users_api
            .expect_recover_account()
            .returning(move |_, _, request| {
                *posted.lock().unwrap() = request;
                Ok(())
            });
    }

    /// Asserts the new password, with `kdf` and `salt`, unwraps the member's user key from the
    /// posted unlock data, and that the posted authentication hash is the one it derives.
    fn assert_new_password_opens_the_members_user_key(
        request: &OrganizationUserResetPasswordRequestModel,
        member: &KeyStore<KeySlotIds>,
        kdf: &Kdf,
        salt: &str,
    ) {
        let authentication = request.authentication_data.as_ref().unwrap();
        assert_eq!(authentication.salt, salt);
        assert_eq!(
            authentication.master_password_authentication_hash,
            MasterPasswordAuthenticationData::derive(NEW_PASSWORD, kdf, salt)
                .unwrap()
                .master_password_authentication_hash
                .to_string()
        );

        let unlock = request.unlock_data.as_ref().unwrap();
        assert_eq!(unlock.salt, salt);
        assert_eq!(unlock.kdf, authentication.kdf);
        let unlock_data = MasterPasswordUnlockData {
            kdf: kdf.clone(),
            master_key_wrapped_user_key: unlock.master_key_wrapped_user_key.parse().unwrap(),
            salt: salt.to_string(),
            contained_key_id: None,
        };
        let mut ctx = member.context();
        let unwrapped = unlock_data
            .unwrap_to_context(NEW_PASSWORD, &mut ctx)
            .unwrap();
        ctx.assert_symmetric_keys_equal(unwrapped, SymmetricKeySlotId::User);
    }

    #[tokio::test]
    async fn test_reset_master_password_wraps_the_members_user_key_with_the_new_password() {
        let organization = TestOrganization::new();
        let member = member_key_store();
        let details = organization.details(Some(organization.account_recovery_key(&member)));
        let posted = Arc::new(Mutex::new(None));

        let recorded = posted.clone();
        let admin = organization.admin(move |mock| serve(mock, details, recorded));

        admin
            .recover_account(
                organization.organization_id,
                OrganizationUserId::new_v4(),
                AccountRecoveryAction::ResetMasterPassword(reset()),
            )
            .await
            .unwrap();

        let request = posted.lock().unwrap().take().unwrap();
        assert_eq!(request.reset_master_password, Some(true));
        assert_eq!(request.reset_two_factor, Some(false));
        // Only the new authentication and unlock data are sent, like the clients did.
        assert_eq!(request.new_master_password_hash, None);
        assert_eq!(request.key, None);
        assert_eq!(
            *request.authentication_data.as_ref().unwrap().kdf,
            KdfRequestModel {
                kdf_type: KdfType::PBKDF2_SHA256,
                iterations: PBKDF2_ITERATIONS,
                memory: None,
                parallelism: None,
            }
        );
        assert_new_password_opens_the_members_user_key(&request, &member, &pbkdf2(), SERVER_SALT);
    }

    #[tokio::test]
    async fn test_reset_master_password_and_two_factor_sets_both_flags() {
        let organization = TestOrganization::new();
        let member = member_key_store();
        let details = organization.details(Some(organization.account_recovery_key(&member)));
        let posted = Arc::new(Mutex::new(None));

        let recorded = posted.clone();
        let admin = organization.admin(move |mock| serve(mock, details, recorded));

        admin
            .recover_account(
                organization.organization_id,
                OrganizationUserId::new_v4(),
                AccountRecoveryAction::ResetMasterPasswordAndTwoFactor(reset()),
            )
            .await
            .unwrap();

        let request = posted.lock().unwrap().take().unwrap();
        assert_eq!(request.reset_master_password, Some(true));
        assert_eq!(request.reset_two_factor, Some(true));
        assert_new_password_opens_the_members_user_key(&request, &member, &pbkdf2(), SERVER_SALT);
    }

    #[tokio::test]
    async fn test_reset_two_factor_sends_only_the_flags() {
        let organization_id = OrganizationId::new_v4();
        let organization_user_id = OrganizationUserId::new_v4();
        let posted = Arc::new(Mutex::new(None));

        let recorded = posted.clone();
        // No organization key: resetting two-step login alone must not need one.
        let admin = client(member_key_store(), move |mock| {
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
        });

        admin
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

    #[tokio::test]
    async fn test_recovery_targets_the_given_member_in_the_given_organization() {
        let organization = TestOrganization::new();
        let organization_id = organization.organization_id;
        let organization_user_id = OrganizationUserId::new_v4();
        let details =
            organization.details(Some(organization.account_recovery_key(&member_key_store())));

        let admin = organization.admin(move |mock| {
            mock.organization_users_api
                .expect_get_reset_password_details()
                .once()
                .withf(move |id, org_id| {
                    assert_eq!(*id, Uuid::from(organization_user_id));
                    assert_eq!(*org_id, organization_id.to_string());
                    true
                })
                .returning(move |_, _| Ok(details.clone()));
            mock.organization_users_api
                .expect_recover_account()
                .once()
                .withf(move |org_id, id, _| {
                    assert_eq!(*org_id, Uuid::from(organization_id));
                    assert_eq!(*id, Uuid::from(organization_user_id));
                    true
                })
                .returning(|_, _, _| Ok(()));
        });

        admin
            .recover_account(
                organization_id,
                organization_user_id,
                AccountRecoveryAction::ResetMasterPassword(reset()),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_email_is_the_salt_when_the_server_returns_none() {
        let organization = TestOrganization::new();
        let member = member_key_store();
        let details = OrganizationUserResetPasswordDetailsResponseModel {
            master_password_salt: None,
            ..organization.details(Some(organization.account_recovery_key(&member)))
        };
        let posted = Arc::new(Mutex::new(None));

        let recorded = posted.clone();
        let admin = organization.admin(move |mock| serve(mock, details, recorded));

        admin
            .recover_account(
                organization.organization_id,
                OrganizationUserId::new_v4(),
                AccountRecoveryAction::ResetMasterPassword(reset()),
            )
            .await
            .unwrap();

        // Servers that predate the salt field salt with the trimmed, lowercased email.
        let request = posted.lock().unwrap().take().unwrap();
        assert_new_password_opens_the_members_user_key(
            &request,
            &member,
            &pbkdf2(),
            "member@example.com",
        );
    }

    #[tokio::test]
    async fn test_argon2id_kdf_settings_of_the_member_are_kept() {
        let organization = TestOrganization::new();
        let member = member_key_store();
        let details = OrganizationUserResetPasswordDetailsResponseModel {
            kdf: Some(KdfType::Argon2id),
            kdf_iterations: Some(2),
            kdf_memory: Some(16),
            kdf_parallelism: Some(1),
            ..organization.details(Some(organization.account_recovery_key(&member)))
        };
        let posted = Arc::new(Mutex::new(None));

        let recorded = posted.clone();
        let admin = organization.admin(move |mock| serve(mock, details, recorded));

        admin
            .recover_account(
                organization.organization_id,
                OrganizationUserId::new_v4(),
                AccountRecoveryAction::ResetMasterPassword(reset()),
            )
            .await
            .unwrap();

        let request = posted.lock().unwrap().take().unwrap();
        assert_eq!(
            *request.unlock_data.as_ref().unwrap().kdf,
            KdfRequestModel {
                kdf_type: KdfType::Argon2id,
                iterations: 2,
                memory: Some(16),
                parallelism: Some(1),
            }
        );
        let argon2id = Kdf::Argon2id {
            iterations: NonZeroU32::new(2).unwrap(),
            memory: NonZeroU32::new(16).unwrap(),
            parallelism: NonZeroU32::new(1).unwrap(),
        };
        assert_new_password_opens_the_members_user_key(&request, &member, &argon2id, SERVER_SALT);
    }

    #[tokio::test]
    async fn test_upgraded_member_new_password_wraps_the_v2_user_key_from_the_upgrade_token() {
        let organization = TestOrganization::new();
        let (v1, v2, token) = upgraded_member();
        let details = OrganizationUserResetPasswordDetailsResponseModel {
            v2_upgrade_token: Some(Box::new(token)),
            // The account recovery key still holds the V1 user key.
            ..organization.details(Some(organization.account_recovery_key(&v1)))
        };
        let posted = Arc::new(Mutex::new(None));

        let recorded = posted.clone();
        let admin = organization.admin(move |mock| serve(mock, details, recorded));

        admin
            .recover_account(
                organization.organization_id,
                OrganizationUserId::new_v4(),
                AccountRecoveryAction::ResetMasterPassword(reset()),
            )
            .await
            .unwrap();

        // The new password opens the V2 user key, which the member's vault is encrypted with.
        let request = posted.lock().unwrap().take().unwrap();
        assert_new_password_opens_the_members_user_key(&request, &v2, &pbkdf2(), SERVER_SALT);
    }

    /// Runs a master password reset against `details` and returns the error. Nothing may be sent
    /// to the server when the member's user key cannot be recovered.
    async fn recover_expecting_failure(
        admin_key_store: KeyStore<KeySlotIds>,
        organization_id: OrganizationId,
        details: Option<OrganizationUserResetPasswordDetailsResponseModel>,
    ) -> RecoverAccountError {
        let admin = client(admin_key_store, move |mock| {
            match details {
                Some(details) => {
                    mock.organization_users_api
                        .expect_get_reset_password_details()
                        .once()
                        .returning(move |_, _| Ok(details.clone()));
                }
                None => {
                    mock.organization_users_api
                        .expect_get_reset_password_details()
                        .never();
                }
            }
            mock.organization_users_api.expect_recover_account().never();
        });

        admin
            .recover_account(
                organization_id,
                OrganizationUserId::new_v4(),
                AccountRecoveryAction::ResetMasterPasswordAndTwoFactor(reset()),
            )
            .await
            .expect_err("the recovery should fail")
    }

    #[tokio::test]
    async fn test_admin_without_the_organization_key_fails_before_any_request() {
        let organization = TestOrganization::new();

        let error =
            recover_expecting_failure(member_key_store(), organization.organization_id, None).await;

        assert!(matches!(error, RecoverAccountError::OrganizationKeyMissing));
    }

    #[tokio::test]
    async fn test_private_key_wrapped_with_another_organization_key_fails() {
        let organization = TestOrganization::new();
        let other = TestOrganization::new();
        let details = OrganizationUserResetPasswordDetailsResponseModel {
            encrypted_private_key: Some(other.wrapped_private_key.clone()),
            ..organization.details(Some(organization.account_recovery_key(&member_key_store())))
        };

        let error = recover_expecting_failure(
            admin_key_store(organization.organization_id, &organization.organization_key),
            organization.organization_id,
            Some(details),
        )
        .await;

        assert!(matches!(
            error,
            RecoverAccountError::OrganizationPrivateKeyUnwrap(
                OrganizationPrivateKeyUnwrapError::UnwrapFailed
            )
        ));
    }

    #[tokio::test]
    async fn test_account_recovery_key_of_another_organization_fails() {
        let organization = TestOrganization::new();
        let other = TestOrganization::new();
        let details = organization.details(Some(other.account_recovery_key(&member_key_store())));

        let error = recover_expecting_failure(
            admin_key_store(organization.organization_id, &organization.organization_key),
            organization.organization_id,
            Some(details),
        )
        .await;

        assert!(matches!(
            error,
            RecoverAccountError::AccountRecoveryUnseal(
                AccountRecoveryUnsealError::DecapsulationFailed
            )
        ));
    }

    #[tokio::test]
    async fn test_malformed_account_recovery_key_fails() {
        let organization = TestOrganization::new();
        let details = organization.details(Some("not an account recovery key".to_string()));

        let error = recover_expecting_failure(
            admin_key_store(organization.organization_id, &organization.organization_key),
            organization.organization_id,
            Some(details),
        )
        .await;

        assert!(matches!(
            error,
            RecoverAccountError::AccountRecoveryParse(AccountRecoveryParseError::Malformed)
        ));
    }

    #[tokio::test]
    async fn test_member_not_enrolled_fails() {
        let organization = TestOrganization::new();

        let error = recover_expecting_failure(
            admin_key_store(organization.organization_id, &organization.organization_key),
            organization.organization_id,
            Some(organization.details(None)),
        )
        .await;

        assert!(matches!(error, RecoverAccountError::MissingField(_)));
    }

    #[tokio::test]
    async fn test_unknown_kdf_fails() {
        let organization = TestOrganization::new();
        let details = OrganizationUserResetPasswordDetailsResponseModel {
            kdf: Some(KdfType::__Unknown(42)),
            ..organization.details(Some(organization.account_recovery_key(&member_key_store())))
        };

        let error = recover_expecting_failure(
            admin_key_store(organization.organization_id, &organization.organization_key),
            organization.organization_id,
            Some(details),
        )
        .await;

        assert!(matches!(
            error,
            RecoverAccountError::MasterPassword(MasterPasswordError::KdfMalformed)
        ));
    }

    #[tokio::test]
    async fn test_upgrade_token_of_another_v1_user_key_fails() {
        let organization = TestOrganization::new();
        let (_, _, other_members_token) = upgraded_member();
        let details = OrganizationUserResetPasswordDetailsResponseModel {
            v2_upgrade_token: Some(Box::new(other_members_token)),
            ..organization.details(Some(organization.account_recovery_key(&member_key_store())))
        };

        let error = recover_expecting_failure(
            admin_key_store(organization.organization_id, &organization.organization_key),
            organization.organization_id,
            Some(details),
        )
        .await;

        assert!(matches!(
            error,
            RecoverAccountError::UpgradeTokenUnwrapFailed
        ));
    }

    #[tokio::test]
    async fn test_malformed_upgrade_token_fails() {
        let organization = TestOrganization::new();
        let (v1, _, token) = upgraded_member();
        let details = OrganizationUserResetPasswordDetailsResponseModel {
            v2_upgrade_token: Some(Box::new(V2UpgradeTokenResponseModel {
                wrapped_user_key2: None,
                ..token
            })),
            ..organization.details(Some(organization.account_recovery_key(&v1)))
        };

        let error = recover_expecting_failure(
            admin_key_store(organization.organization_id, &organization.organization_key),
            organization.organization_id,
            Some(details),
        )
        .await;

        assert!(matches!(error, RecoverAccountError::UpgradeTokenMalformed));
    }

    /// A member's client, signed in, whose enrollment requests are recorded in `enrolled`.
    async fn member_client(
        organization: &TestOrganization,
        enrolled: Arc<Mutex<Vec<Option<String>>>>,
    ) -> AccountRecoveryMemberClient {
        let public_key = B64::from(organization.public_key.to_der().unwrap().as_ref()).to_string();
        let member = AccountRecoveryMemberClient {
            client: Client::new_test(None),
            key_store: member_key_store(),
            api_configurations: Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(move |mock| {
                    mock.organizations_api
                        .expect_get_public_key()
                        .returning(move |_| {
                            Ok(OrganizationPublicKeyResponseModel {
                                object: None,
                                public_key: Some(public_key.clone()),
                            })
                        });
                    mock.organization_users_api
                        .expect_put_reset_password_enrollment()
                        .returning(move |_, _, body| {
                            enrolled
                                .lock()
                                .unwrap()
                                .push(body.and_then(|body| body.reset_password_key));
                            Ok(())
                        });
                }),
            )),
        };
        member
            .client
            .internal
            .init_user_id(UserId::new(MEMBER_USER_ID.parse().unwrap()))
            .await
            .unwrap();
        member
    }

    /// The complete flow: the member enrolls through the SDK, and an admin recovers the account
    /// from the key the member enrolled with. The new password must open the member's own user
    /// key, which proves the key the member shared is the one the admin recovered.
    #[tokio::test]
    async fn test_enrolling_then_recovering_sets_a_password_that_opens_the_members_user_key() {
        let organization = TestOrganization::new();
        let enrolled = Arc::new(Mutex::new(Vec::new()));
        let member = member_client(&organization, enrolled.clone()).await;

        // 1. The member enrolls, trusting the fingerprint of the organization's public key.
        let phrase = member
            .get_organization_public_key_fingerprint(organization.organization_id)
            .await
            .unwrap();
        member
            .enroll_in_account_recovery(
                organization.organization_id,
                AccountRecoveryEnrollmentVerification::Otp("123456".to_string()),
                AccountRecoveryEnrollmentTrust::ManuallyTrustedFingerprint {
                    fingerprint_phrase: phrase,
                },
            )
            .await
            .unwrap();
        let account_recovery_key = enrolled.lock().unwrap()[0].clone();

        // 2. The admin recovers the member's account from the key the member enrolled with.
        let details = organization.details(account_recovery_key);
        let posted = Arc::new(Mutex::new(None));
        let recorded = posted.clone();
        let admin = organization.admin(move |mock| serve(mock, details, recorded));
        admin
            .recover_account(
                organization.organization_id,
                OrganizationUserId::new_v4(),
                AccountRecoveryAction::ResetMasterPassword(reset()),
            )
            .await
            .unwrap();

        // 3. The new password opens the member's user key.
        let request = posted.lock().unwrap().take().unwrap();
        assert_new_password_opens_the_members_user_key(
            &request,
            &member.key_store,
            &pbkdf2(),
            SERVER_SALT,
        );
    }

    /// After the member withdraws, the organization holds no key, so an admin can no longer set the
    /// member a new password.
    #[tokio::test]
    async fn test_enrolling_then_withdrawing_leaves_nothing_to_recover() {
        let organization = TestOrganization::new();
        let enrolled = Arc::new(Mutex::new(Vec::new()));
        let member = member_client(&organization, enrolled.clone()).await;

        // 1. The member enrolls, then withdraws.
        member
            .enroll_in_account_recovery(
                organization.organization_id,
                AccountRecoveryEnrollmentVerification::Otp("123456".to_string()),
                AccountRecoveryEnrollmentTrust::Untrusted,
            )
            .await
            .unwrap();
        member
            .withdraw_from_account_recovery(organization.organization_id)
            .await
            .unwrap();
        // The organization stores whatever the latest enrollment request carried.
        let stored = enrolled.lock().unwrap().last().cloned().unwrap();
        assert_eq!(stored, None);

        // 2. The admin finds no key to recover the member's account with.
        let error = recover_expecting_failure(
            admin_key_store(organization.organization_id, &organization.organization_key),
            organization.organization_id,
            Some(organization.details(stored)),
        )
        .await;

        assert!(matches!(error, RecoverAccountError::MissingField(_)));
    }
}
