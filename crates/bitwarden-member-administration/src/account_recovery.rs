//! Recovering a member's account: an owner or admin sets a new master password for the member.
//!
//! The client reads the member's account recovery details from the server and sends the result back
//! to the server. This module does only the cryptography in between: it recovers the member's
//! current user key and wraps it with the new master password.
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
//!
//! Wrapping the V1 user key with the new master password would leave the member unable to unlock
//! the vault.

use bitwarden_core::{
    OrganizationId,
    key_management::{
        KeySlotIds, MasterPasswordAuthenticationData, MasterPasswordError,
        MasterPasswordUnlockData, SymmetricKeySlotId, V2UpgradeToken,
    },
};
use bitwarden_crypto::{EncString, Kdf, KeyStoreContext};
use bitwarden_error::bitwarden_error;
use bitwarden_organization_crypto::{
    account_recovery::{AccountRecovery, AccountRecoveryUnsealError},
    organization_private_key::OrganizationPrivateKey,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::OrganizationUsersManagementClient;

/// The member's account recovery details, as the server returns them, and the new master password.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record(input)]
pub struct AccountRecoveryMasterPasswordRequest {
    /// The organization's private key, wrapped with the organization key.
    pub wrapped_organization_private_key: EncString,
    /// The member's account recovery key, which the server names the reset password key.
    pub account_recovery_key: String,
    /// The membership's V2 upgrade token. The server returns it only while the account recovery
    /// key holds the member's V1 user key.
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub v2_upgrade_token: Option<V2UpgradeToken>,
    /// The member's KDF settings.
    pub kdf: Kdf,
    /// The member's master password salt.
    pub salt: String,
    /// The new master password for the member.
    pub new_master_password: String,
}

/// The member's new master password data, to send to the server.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record]
pub struct AccountRecoveryMasterPasswordResponse {
    /// Authenticates the member with the new master password.
    pub authentication_data: MasterPasswordAuthenticationData,
    /// The member's current user key, wrapped with the new master password.
    pub unlock_data: MasterPasswordUnlockData,
}

/// Errors returned when making the member's new master password data.
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum AccountRecoveryMasterPasswordError {
    /// The organization key is not in the key store.
    #[error("The organization key is not available")]
    OrganizationKeyMissing,
    /// The wrapped private key is corrupted, in no format this client knows, or was wrapped with an
    /// organization key other than the one this client holds.
    #[error("The organization's private key could not be unwrapped with the organization key")]
    OrganizationPrivateKeyUnwrapFailed,
    /// The account recovery key is in no format this client knows, for example because it is
    /// corrupted.
    #[error("The account recovery key is malformed")]
    MalformedAccountRecoveryKey,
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
    /// The new master password data could not be derived.
    #[error(transparent)]
    MasterPassword(#[from] MasterPasswordError),
}

/// Errors that stop the member's current user key from being recovered.
#[derive(Debug, Error)]
pub(crate) enum CurrentMemberUserKeyError {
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
/// upgrade token, unwraps the V2 user key with it. Returns the id of the member's current user key
/// in the context.
pub(crate) fn unseal_current_member_user_key(
    account_recovery: &AccountRecovery,
    upgrade_token: Option<&V2UpgradeToken>,
    organization_private_key: &OrganizationPrivateKey<KeySlotIds>,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<SymmetricKeySlotId, CurrentMemberUserKeyError> {
    let user_key = account_recovery
        .unseal_member_user_key(organization_private_key, ctx)
        .map_err(|error| match error {
            AccountRecoveryUnsealError::DecapsulationFailed => {
                CurrentMemberUserKeyError::AccountRecoveryKeyDecapsulationFailed
            }
            AccountRecoveryUnsealError::PrivateKeyNotInContext => {
                CurrentMemberUserKeyError::OrganizationPrivateKeyNotInContext
            }
        })?;

    let Some(upgrade_token) = upgrade_token else {
        return Ok(user_key);
    };

    // Unwrapping cross-validates both halves of the token, so a tampered token fails here.
    upgrade_token
        .unwrap_v2(user_key, ctx)
        .map_err(|_| CurrentMemberUserKeyError::UpgradeTokenUnwrapFailed)
}

#[bitwarden_ffi::wasm_export]
impl OrganizationUsersManagementClient {
    /// Makes the master password data that recovers a member's account with a new master password.
    ///
    /// Recovers the member's current user key from the account recovery details and wraps it with
    /// the new master password. The organization key must be in the key store.
    pub fn make_account_recovery_master_password(
        &self,
        organization_id: OrganizationId,
        request: AccountRecoveryMasterPasswordRequest,
    ) -> Result<AccountRecoveryMasterPasswordResponse, AccountRecoveryMasterPasswordError> {
        let organization_key = SymmetricKeySlotId::Organization(organization_id);
        let mut ctx = self.key_store.context();
        if !ctx.has_symmetric_key(organization_key) {
            return Err(AccountRecoveryMasterPasswordError::OrganizationKeyMissing);
        }

        let organization_private_key = OrganizationPrivateKey::unwrap_with_organization_key(
            organization_key,
            &request.wrapped_organization_private_key,
            &mut ctx,
        )
        .map_err(|_| AccountRecoveryMasterPasswordError::OrganizationPrivateKeyUnwrapFailed)?;
        let account_recovery: AccountRecovery = request
            .account_recovery_key
            .parse()
            .map_err(|_| AccountRecoveryMasterPasswordError::MalformedAccountRecoveryKey)?;

        let user_key = unseal_current_member_user_key(
            &account_recovery,
            request.v2_upgrade_token.as_ref(),
            &organization_private_key,
            &mut ctx,
        )
        .map_err(|error| match error {
            CurrentMemberUserKeyError::AccountRecoveryKeyDecapsulationFailed => {
                AccountRecoveryMasterPasswordError::AccountRecoveryKeyDecapsulationFailed
            }
            CurrentMemberUserKeyError::OrganizationPrivateKeyNotInContext => {
                AccountRecoveryMasterPasswordError::OrganizationPrivateKeyNotInContext
            }
            CurrentMemberUserKeyError::UpgradeTokenUnwrapFailed => {
                AccountRecoveryMasterPasswordError::UpgradeTokenUnwrapFailed
            }
        })?;

        let authentication_data = MasterPasswordAuthenticationData::derive(
            &request.new_master_password,
            &request.kdf,
            &request.salt,
        )?;
        let unlock_data = MasterPasswordUnlockData::derive(
            &request.new_master_password,
            &request.kdf,
            &request.salt,
            user_key,
            &ctx,
        )?;

        Ok(AccountRecoveryMasterPasswordResponse {
            authentication_data,
            unlock_data,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroU32, sync::Arc};

    use bitwarden_api_api::apis::ApiClient;
    use bitwarden_core::{
        Client, client::ApiConfigurations, key_management::create_test_crypto_with_user_and_org_key,
    };
    use bitwarden_crypto::{
        PublicKeyEncryptionAlgorithm, SymmetricCryptoKey, SymmetricKeyAlgorithm,
    };

    use super::*;

    const NEW_MASTER_PASSWORD: &str = "new master password";
    const SALT: &str = "member@example.com";

    fn kdf() -> Kdf {
        Kdf::PBKDF2 {
            iterations: NonZeroU32::new(600_000).unwrap(),
        }
    }

    /// An organization with its key in the key store and its wrapped private key.
    struct TestOrganization {
        client: OrganizationUsersManagementClient,
        organization_id: OrganizationId,
        wrapped_private_key: EncString,
    }

    /// A member's account recovery details and the member's current user key.
    struct TestMember {
        account_recovery_key: String,
        v2_upgrade_token: Option<V2UpgradeToken>,
        current_user_key: SymmetricCryptoKey,
    }

    impl TestOrganization {
        fn new() -> Self {
            let organization_id = OrganizationId::new_v4();
            let key_store = create_test_crypto_with_user_and_org_key(
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
                organization_id,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            );

            let wrapped_private_key = {
                let mut ctx = key_store.context();
                let private_key = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
                ctx.wrap_private_key(
                    SymmetricKeySlotId::Organization(organization_id),
                    private_key,
                )
                .unwrap()
            };

            Self {
                client: OrganizationUsersManagementClient {
                    client: Client::new_test(None),
                    key_store,
                    api_configurations: Arc::new(ApiConfigurations::from_api_client(
                        ApiClient::new_mocked(|_| {}),
                    )),
                },
                organization_id,
                wrapped_private_key,
            }
        }

        /// Encapsulates `user_key` to this organization as an account recovery key.
        fn account_recovery_key(
            &self,
            user_key: SymmetricKeySlotId,
            ctx: &mut KeyStoreContext<KeySlotIds>,
        ) -> String {
            let organization_private_key = OrganizationPrivateKey::unwrap_with_organization_key(
                SymmetricKeySlotId::Organization(self.organization_id),
                &self.wrapped_private_key,
                ctx,
            )
            .unwrap();
            let account_recovery = AccountRecovery::make(
                user_key,
                &organization_private_key.public_key(ctx).unwrap(),
                &organization_private_key.trust_proof(),
                ctx,
            )
            .unwrap();
            String::from(&account_recovery)
        }

        /// A member whose account recovery key holds the member's only user key.
        fn member_without_upgrade(&self, algorithm: SymmetricKeyAlgorithm) -> TestMember {
            let mut ctx = self.client.key_store.context();
            let user_key = ctx.make_symmetric_key(algorithm);

            TestMember {
                account_recovery_key: self.account_recovery_key(user_key, &mut ctx),
                v2_upgrade_token: None,
                current_user_key: get_symmetric_key(user_key, &ctx),
            }
        }

        /// A member who upgraded from a V1 to a V2 user key: the account recovery key holds the V1
        /// user key and the upgrade token holds the V2 one.
        fn upgraded_member(&self) -> TestMember {
            let mut ctx = self.client.key_store.context();
            let v1_user_key = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
            let v2_user_key = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);

            TestMember {
                account_recovery_key: self.account_recovery_key(v1_user_key, &mut ctx),
                v2_upgrade_token: Some(
                    V2UpgradeToken::create::<KeySlotIds>(v1_user_key, v2_user_key, &ctx).unwrap(),
                ),
                current_user_key: get_symmetric_key(v2_user_key, &ctx),
            }
        }

        fn request(&self, member: &TestMember) -> AccountRecoveryMasterPasswordRequest {
            AccountRecoveryMasterPasswordRequest {
                wrapped_organization_private_key: self.wrapped_private_key.clone(),
                account_recovery_key: member.account_recovery_key.clone(),
                v2_upgrade_token: member.v2_upgrade_token.clone(),
                kdf: kdf(),
                salt: SALT.to_owned(),
                new_master_password: NEW_MASTER_PASSWORD.to_owned(),
            }
        }

        fn make(
            &self,
            request: AccountRecoveryMasterPasswordRequest,
        ) -> Result<AccountRecoveryMasterPasswordResponse, AccountRecoveryMasterPasswordError>
        {
            self.client
                .make_account_recovery_master_password(self.organization_id, request)
        }

        /// Unwraps the user key from the unlock data with the new master password.
        fn unlock(&self, unlock_data: &MasterPasswordUnlockData) -> SymmetricCryptoKey {
            let mut ctx = self.client.key_store.context();
            let user_key = unlock_data
                .unwrap_to_context(NEW_MASTER_PASSWORD, &mut ctx)
                .unwrap();
            get_symmetric_key(user_key, &ctx)
        }
    }

    fn get_symmetric_key(
        key: SymmetricKeySlotId,
        ctx: &KeyStoreContext<KeySlotIds>,
    ) -> SymmetricCryptoKey {
        #[allow(deprecated)]
        ctx.dangerous_get_symmetric_key(key).unwrap().clone()
    }

    #[test]
    fn test_v1_member_unlock_data_wraps_the_v1_user_key() {
        let organization = TestOrganization::new();
        let member = organization.member_without_upgrade(SymmetricKeyAlgorithm::Aes256CbcHmac);

        let response = organization.make(organization.request(&member)).unwrap();

        assert_eq!(
            organization.unlock(&response.unlock_data),
            member.current_user_key
        );
    }

    #[test]
    fn test_v2_member_without_upgrade_token_unlock_data_wraps_the_v2_user_key() {
        let organization = TestOrganization::new();
        let member = organization.member_without_upgrade(SymmetricKeyAlgorithm::XAes256Gcm);

        let response = organization.make(organization.request(&member)).unwrap();

        assert_eq!(
            organization.unlock(&response.unlock_data),
            member.current_user_key
        );
        assert_eq!(
            response.unlock_data.contained_key_id,
            member.current_user_key.key_id()
        );
    }

    #[test]
    fn test_upgraded_member_unlock_data_wraps_the_v2_user_key_from_the_upgrade_token() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();

        let response = organization.make(organization.request(&member)).unwrap();

        assert_eq!(
            organization.unlock(&response.unlock_data),
            member.current_user_key
        );
        assert_eq!(
            response.unlock_data.contained_key_id,
            member.current_user_key.key_id()
        );
    }

    #[test]
    fn test_authentication_data_is_derived_from_the_new_master_password() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();

        let response = organization.make(organization.request(&member)).unwrap();

        let expected =
            MasterPasswordAuthenticationData::derive(NEW_MASTER_PASSWORD, &kdf(), SALT).unwrap();
        assert_eq!(
            response
                .authentication_data
                .master_password_authentication_hash,
            expected.master_password_authentication_hash
        );
        assert_eq!(response.authentication_data.kdf, kdf());
        assert_eq!(response.authentication_data.salt, SALT);
        assert_eq!(response.unlock_data.kdf, kdf());
        assert_eq!(response.unlock_data.salt, SALT);
    }

    #[test]
    fn test_missing_organization_key_fails() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();

        let result = organization.client.make_account_recovery_master_password(
            OrganizationId::new_v4(),
            organization.request(&member),
        );

        assert!(matches!(
            result,
            Err(AccountRecoveryMasterPasswordError::OrganizationKeyMissing)
        ));
    }

    #[test]
    fn test_private_key_of_another_organization_fails_to_unwrap() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();
        let mut request = organization.request(&member);
        request.wrapped_organization_private_key = TestOrganization::new().wrapped_private_key;

        let result = organization.make(request);

        assert!(matches!(
            result,
            Err(AccountRecoveryMasterPasswordError::OrganizationPrivateKeyUnwrapFailed)
        ));
    }

    #[test]
    fn test_malformed_account_recovery_key_fails() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();
        let mut request = organization.request(&member);
        request.account_recovery_key = "not an account recovery key".to_owned();

        let result = organization.make(request);

        assert!(matches!(
            result,
            Err(AccountRecoveryMasterPasswordError::MalformedAccountRecoveryKey)
        ));
    }

    #[test]
    fn test_account_recovery_key_of_another_organization_fails_to_decapsulate() {
        let organization = TestOrganization::new();
        let other_organization = TestOrganization::new();
        let member = other_organization.upgraded_member();

        let result = organization.make(organization.request(&member));

        assert!(matches!(
            result,
            Err(AccountRecoveryMasterPasswordError::AccountRecoveryKeyDecapsulationFailed)
        ));
    }

    #[test]
    fn test_upgrade_token_of_another_v1_user_key_fails_to_unwrap() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();
        let mut request = organization.request(&member);
        request.v2_upgrade_token = organization.upgraded_member().v2_upgrade_token;

        let result = organization.make(request);

        assert!(matches!(
            result,
            Err(AccountRecoveryMasterPasswordError::UpgradeTokenUnwrapFailed)
        ));
    }
}
