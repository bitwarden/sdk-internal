//! Approving a member's pending admin device request: an account recovery administrator shares the
//! member's user key with the device that made the request.
//!
//! The client reads the member's account recovery details from the server and sends the result back
//! to the server. This module fetches the device's public key, checks it against the fingerprint
//! the admin confirmed, recovers the member's current user key and encapsulates it to that public
//! key. After a V1 to V2 upgrade, the account recovery key can still hold the V1 user key. Sharing
//! the V1 user key would leave the member unable to unlock the vault on the device.

use bitwarden_core::{
    ApiError, OrganizationId,
    auth::AuthRequestFingerprint,
    key_management::{SymmetricKeySlotId, V2UpgradeToken},
};
use bitwarden_crypto::{EncString, PublicKey, SpkiPublicKeyBytes, UnsignedSharedKey};
use bitwarden_encoding::B64;
use bitwarden_error::bitwarden_error;
use bitwarden_organization_account_recovery::{MemberUserKeyError, unseal_member_user_key};
use bitwarden_organization_crypto::{
    account_recovery::AccountRecovery, organization_private_key::OrganizationPrivateKey,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::OrganizationDeviceApprovalsClient;

/// The member's account recovery details, as the server returns them, and the fingerprint the
/// admin confirmed for the device that made the request.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record(input)]
pub struct DeviceApprovalRequest {
    /// The organization's private key, wrapped with the organization key.
    pub wrapped_organization_private_key: EncString,
    /// The member's account recovery key, which the server names the reset password key.
    pub account_recovery_key: String,
    /// The membership's V2 upgrade token. The server returns it only while the account recovery
    /// key holds the member's V1 user key.
    #[cfg_attr(feature = "wasm", tsify(optional))]
    pub v2_upgrade_token: Option<V2UpgradeToken>,
    /// The fingerprint the admin confirmed, from
    /// [`PendingAdminDeviceRequestView::fingerprint`](crate::PendingAdminDeviceRequestView::fingerprint).
    pub fingerprint: AuthRequestFingerprint,
}

/// The approval of the member's pending admin device request, to send to the server.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record]
pub struct DeviceApprovalResponse {
    /// The member's current user key, encapsulated to the device's public key.
    pub encrypted_user_key: UnsignedSharedKey,
}

/// Errors returned when making the approval of a member's pending admin device request.
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum DeviceApprovalError {
    /// Fetching the organization's pending requests failed.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// The organization has no pending request with the fingerprint's id: it was answered, expired,
    /// or belongs to another organization.
    #[error("The pending device request was not found")]
    PendingRequestNotFound,
    /// The pending request's public key does not match the confirmed fingerprint, or is malformed.
    #[error("The device public key does not match the fingerprint")]
    UntrustedPublicKey,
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
    /// The member's user key could not be encapsulated to the device public key.
    #[error("The member's user key could not be encapsulated to the device public key")]
    UserKeyEncapsulationFailed,
}

#[bitwarden_ffi::wasm_export]
impl OrganizationDeviceApprovalsClient {
    /// Makes the approval of a member's pending admin device request.
    ///
    /// Fetches the pending request named by the fingerprint, checks its public key against the
    /// fingerprint, recovers the member's current user key from the account recovery details and
    /// encapsulates it to that public key. The organization key must be in the key store.
    pub async fn make_device_approval(
        &self,
        organization_id: OrganizationId,
        request: DeviceApprovalRequest,
    ) -> Result<DeviceApprovalResponse, DeviceApprovalError> {
        // Checked before any key is touched: a mismatch never unseals the member's user key.
        let device_public_key = self
            .fetch_device_key(organization_id, &request.fingerprint)
            .await?;

        let organization_key = SymmetricKeySlotId::Organization(organization_id);
        let mut ctx = self.key_store.context();
        if !ctx.has_symmetric_key(organization_key) {
            return Err(DeviceApprovalError::OrganizationKeyMissing);
        }

        let organization_private_key = OrganizationPrivateKey::unwrap_with_organization_key(
            organization_key,
            &request.wrapped_organization_private_key,
            &mut ctx,
        )
        .map_err(|_| DeviceApprovalError::OrganizationPrivateKeyUnwrapFailed)?;
        let account_recovery: AccountRecovery = request
            .account_recovery_key
            .parse()
            .map_err(|_| DeviceApprovalError::MalformedAccountRecoveryKey)?;

        let user_key = unseal_member_user_key(
            &account_recovery,
            request.v2_upgrade_token.as_ref(),
            &organization_private_key,
            &mut ctx,
        )
        .map_err(|error| match error {
            MemberUserKeyError::AccountRecoveryKeyDecapsulationFailed => {
                DeviceApprovalError::AccountRecoveryKeyDecapsulationFailed
            }
            MemberUserKeyError::OrganizationPrivateKeyNotInContext => {
                DeviceApprovalError::OrganizationPrivateKeyNotInContext
            }
            MemberUserKeyError::UpgradeTokenUnwrapFailed => {
                DeviceApprovalError::UpgradeTokenUnwrapFailed
            }
        })?;

        let encrypted_user_key = UnsignedSharedKey::encapsulate(user_key, &device_public_key, &ctx)
            .map_err(|_| DeviceApprovalError::UserKeyEncapsulationFailed)?;

        Ok(DeviceApprovalResponse { encrypted_user_key })
    }
}

impl OrganizationDeviceApprovalsClient {
    /// Fetches the organization's pending request `fingerprint.auth_request_id` and returns its
    /// public key if it derives `fingerprint`.
    async fn fetch_device_key(
        &self,
        organization_id: OrganizationId,
        fingerprint: &AuthRequestFingerprint,
    ) -> Result<PublicKey, DeviceApprovalError> {
        let response = self
            .api_configurations
            .api_client
            .organization_auth_requests_api()
            .get_pending_requests(organization_id.into())
            .await?;

        let auth_request_id = fingerprint.auth_request_id.into();
        let pending = response
            .data
            .unwrap_or_default()
            .into_iter()
            .find(|pending| pending.id == Some(auth_request_id))
            .ok_or(DeviceApprovalError::PendingRequestNotFound)?;

        let (Some(email), Some(public_key)) = (pending.email, pending.public_key) else {
            return Err(DeviceApprovalError::UntrustedPublicKey);
        };
        let public_key = public_key
            .parse::<B64>()
            .ok()
            .and_then(|der| PublicKey::from_der(&SpkiPublicKeyBytes::from(&der)).ok())
            .ok_or(DeviceApprovalError::UntrustedPublicKey)?;

        let derived =
            AuthRequestFingerprint::derive(fingerprint.auth_request_id, &email, &public_key)
                .map_err(|_| DeviceApprovalError::UntrustedPublicKey)?;
        if derived != *fingerprint {
            return Err(DeviceApprovalError::UntrustedPublicKey);
        }

        Ok(public_key)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitwarden_api_api::{
        apis::ApiClient,
        models::{
            PendingOrganizationAuthRequestResponseModel,
            PendingOrganizationAuthRequestResponseModelListResponseModel,
        },
    };
    use bitwarden_core::{
        AuthRequestId,
        client::ApiConfigurations,
        key_management::{KeySlotIds, create_test_crypto_with_user_and_org_key},
    };
    use bitwarden_crypto::{
        KeyStoreContext, PrivateKey, PublicKeyEncryptionAlgorithm, SymmetricCryptoKey,
        SymmetricKeyAlgorithm,
    };

    use super::*;

    /// An organization with its key in the key store and its wrapped private key.
    struct TestOrganization {
        client: OrganizationDeviceApprovalsClient,
        organization_id: OrganizationId,
        wrapped_private_key: EncString,
    }

    /// A member's account recovery details and the member's current user key.
    struct TestMember {
        account_recovery_key: String,
        v2_upgrade_token: Option<V2UpgradeToken>,
        current_user_key: SymmetricCryptoKey,
    }

    const EMAIL: &str = "member@bitwarden.com";

    /// The device that made the request.
    struct TestDevice {
        auth_request_id: AuthRequestId,
        private_key: PrivateKey,
    }

    impl TestDevice {
        fn new() -> Self {
            Self {
                auth_request_id: AuthRequestId::new_v4(),
                private_key: PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1),
            }
        }

        fn public_key(&self) -> B64 {
            B64::from(self.private_key.to_public_key().to_der().unwrap().as_ref())
        }

        /// The fingerprint the admin confirms for this device's request.
        fn fingerprint(&self) -> AuthRequestFingerprint {
            AuthRequestFingerprint::derive(
                self.auth_request_id,
                EMAIL,
                &self.private_key.to_public_key(),
            )
            .unwrap()
        }

        /// This device's request, as the server lists it among the organization's pending ones.
        fn pending(&self) -> PendingOrganizationAuthRequestResponseModel {
            PendingOrganizationAuthRequestResponseModel {
                id: Some(self.auth_request_id.into()),
                email: Some(EMAIL.to_owned()),
                public_key: Some(self.public_key().to_string()),
                ..Default::default()
            }
        }

        /// Decapsulates the user key that the device receives on approval.
        fn decapsulate(&self, encrypted_user_key: &UnsignedSharedKey) -> SymmetricCryptoKey {
            #[expect(deprecated)]
            encrypted_user_key
                .decapsulate_key_unsigned(&self.private_key)
                .unwrap()
        }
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
                client: OrganizationDeviceApprovalsClient {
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

        fn request(&self, member: &TestMember, device: &TestDevice) -> DeviceApprovalRequest {
            DeviceApprovalRequest {
                wrapped_organization_private_key: self.wrapped_private_key.clone(),
                account_recovery_key: member.account_recovery_key.clone(),
                v2_upgrade_token: member.v2_upgrade_token.clone(),
                fingerprint: device.fingerprint(),
            }
        }

        /// A client whose server lists `pending` as the organization's pending requests.
        fn client_listing(
            &self,
            pending: Vec<PendingOrganizationAuthRequestResponseModel>,
        ) -> OrganizationDeviceApprovalsClient {
            let api_client = ApiClient::new_mocked(move |mock| {
                mock.organization_auth_requests_api
                    .expect_get_pending_requests()
                    .returning(move |_| {
                        Ok(
                            PendingOrganizationAuthRequestResponseModelListResponseModel {
                                object: None,
                                data: Some(pending.clone()),
                                continuation_token: None,
                            },
                        )
                    });
            });

            OrganizationDeviceApprovalsClient {
                key_store: self.client.key_store.clone(),
                api_configurations: Arc::new(ApiConfigurations::from_api_client(api_client)),
            }
        }

        /// Makes the approval with `device`'s request pending on the server.
        async fn make(
            &self,
            request: DeviceApprovalRequest,
            device: &TestDevice,
        ) -> Result<DeviceApprovalResponse, DeviceApprovalError> {
            self.client_listing(vec![device.pending()])
                .make_device_approval(self.organization_id, request)
                .await
        }
    }

    fn get_symmetric_key(
        key: SymmetricKeySlotId,
        ctx: &KeyStoreContext<KeySlotIds>,
    ) -> SymmetricCryptoKey {
        #[allow(deprecated)]
        ctx.dangerous_get_symmetric_key(key).unwrap().clone()
    }

    #[tokio::test]
    async fn test_v1_member_device_receives_the_v1_user_key() {
        let organization = TestOrganization::new();
        let member = organization.member_without_upgrade(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let device = TestDevice::new();

        let response = organization
            .make(organization.request(&member, &device), &device)
            .await
            .unwrap();

        assert_eq!(
            device.decapsulate(&response.encrypted_user_key),
            member.current_user_key
        );
    }

    #[tokio::test]
    async fn test_v2_member_without_upgrade_token_device_receives_the_v2_user_key() {
        let organization = TestOrganization::new();
        let member = organization.member_without_upgrade(SymmetricKeyAlgorithm::XAes256Gcm);
        let device = TestDevice::new();

        let response = organization
            .make(organization.request(&member, &device), &device)
            .await
            .unwrap();

        assert_eq!(
            device.decapsulate(&response.encrypted_user_key),
            member.current_user_key
        );
    }

    #[tokio::test]
    async fn test_upgraded_member_device_receives_the_v2_user_key_from_the_upgrade_token() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();
        let device = TestDevice::new();

        let response = organization
            .make(organization.request(&member, &device), &device)
            .await
            .unwrap();

        assert_eq!(
            device.decapsulate(&response.encrypted_user_key),
            member.current_user_key
        );
    }

    #[tokio::test]
    async fn test_missing_organization_key_fails() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();

        let device = TestDevice::new();

        let result = organization
            .client_listing(vec![device.pending()])
            .make_device_approval(
                OrganizationId::new_v4(),
                organization.request(&member, &device),
            )
            .await;

        assert!(matches!(
            result,
            Err(DeviceApprovalError::OrganizationKeyMissing)
        ));
    }

    #[tokio::test]
    async fn test_private_key_of_another_organization_fails_to_unwrap() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();
        let device = TestDevice::new();
        let mut request = organization.request(&member, &device);
        request.wrapped_organization_private_key = TestOrganization::new().wrapped_private_key;

        let result = organization.make(request, &device).await;

        assert!(matches!(
            result,
            Err(DeviceApprovalError::OrganizationPrivateKeyUnwrapFailed)
        ));
    }

    #[tokio::test]
    async fn test_malformed_account_recovery_key_fails() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();
        let device = TestDevice::new();
        let mut request = organization.request(&member, &device);
        request.account_recovery_key = "not an account recovery key".to_owned();

        let result = organization.make(request, &device).await;

        assert!(matches!(
            result,
            Err(DeviceApprovalError::MalformedAccountRecoveryKey)
        ));
    }

    #[tokio::test]
    async fn test_account_recovery_key_of_another_organization_fails_to_decapsulate() {
        let organization = TestOrganization::new();
        let member = TestOrganization::new().upgraded_member();

        let device = TestDevice::new();

        let result = organization
            .make(organization.request(&member, &device), &device)
            .await;

        assert!(matches!(
            result,
            Err(DeviceApprovalError::AccountRecoveryKeyDecapsulationFailed)
        ));
    }

    #[tokio::test]
    async fn test_upgrade_token_of_another_v1_user_key_fails_to_unwrap() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();
        let device = TestDevice::new();
        let mut request = organization.request(&member, &device);
        request.v2_upgrade_token = organization.upgraded_member().v2_upgrade_token;

        let result = organization.make(request, &device).await;

        assert!(matches!(
            result,
            Err(DeviceApprovalError::UpgradeTokenUnwrapFailed)
        ));
    }

    #[tokio::test]
    async fn test_device_key_not_matching_the_fingerprint_is_untrusted() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();
        let device = TestDevice::new();
        let mut substituted = device.pending();
        substituted.public_key = Some(TestDevice::new().public_key().to_string());

        let result = organization
            .client_listing(vec![substituted])
            .make_device_approval(
                organization.organization_id,
                organization.request(&member, &device),
            )
            .await;

        assert!(matches!(
            result,
            Err(DeviceApprovalError::UntrustedPublicKey)
        ));
    }

    #[tokio::test]
    async fn test_malformed_device_public_key_is_untrusted() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();
        let device = TestDevice::new();
        let mut malformed = device.pending();
        malformed.public_key = Some(B64::from(b"not a public key".as_slice()).to_string());

        let result = organization
            .client_listing(vec![malformed])
            .make_device_approval(
                organization.organization_id,
                organization.request(&member, &device),
            )
            .await;

        assert!(matches!(
            result,
            Err(DeviceApprovalError::UntrustedPublicKey)
        ));
    }

    #[tokio::test]
    async fn test_request_not_pending_is_not_found() {
        let organization = TestOrganization::new();
        let member = organization.upgraded_member();
        let device = TestDevice::new();

        let result = organization
            .client_listing(vec![TestDevice::new().pending()])
            .make_device_approval(
                organization.organization_id,
                organization.request(&member, &device),
            )
            .await;

        assert!(matches!(
            result,
            Err(DeviceApprovalError::PendingRequestNotFound)
        ));
    }
}
