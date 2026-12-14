use std::{collections::HashMap, sync::Arc};

use bitwarden_api_api::models::{
    OrganizationUserBulkRequestModel, OrganizationUserPublicKeyResponseModel,
};
use bitwarden_core::{
    ApiError, Client, FromClient, MissingFieldError, OrganizationId,
    client::{ApiConfigurations, FromClientPart},
    key_management::{KeySlotIds, SymmetricKeySlotId},
    require,
};
use bitwarden_crypto::{CryptoError, KeyStore, UnsignedSharedKey};
use bitwarden_crypto_identity::{
    CryptoIdentityError, Fingerprint, FingerprintEntityType, FingerprintTrust, parse_public_key,
    verify_trust,
};
use bitwarden_error::bitwarden_error;
use bitwarden_organizations::OrganizationUserId;
use thiserror::Error;
use uuid::Uuid;

use crate::{DirectOrganizationInvite, MemberFingerprint, MemberKey, OrganizationUserBulkResponse};

/// Errors returned from [`OrganizationUsersManagementClient`] operations.
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum OrganizationUsersManagementError {
    /// The request failed as a whole.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// A required field was missing from the server response.
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    /// A member's public key is malformed or does not match the confirmed fingerprint.
    #[error(transparent)]
    CryptoIdentity(#[from] CryptoIdentityError),
    /// The organization key could not be encapsulated to a member's public key.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// Client for administering the members of an organization.
#[bitwarden_ffi::wasm_object]
pub struct OrganizationUsersManagementClient {
    pub(crate) api_configurations: Arc<ApiConfigurations>,
    pub(crate) key_store: KeyStore<KeySlotIds>,
}

impl FromClient for OrganizationUsersManagementClient {
    fn from_client(client: &Client) -> Self {
        Self {
            api_configurations: FromClientPart::get_part(client),
            key_store: FromClientPart::get_part(client),
        }
    }
}

#[bitwarden_ffi::wasm_export]
impl OrganizationUsersManagementClient {
    /// Fetches the public keys of the given members and returns their fingerprints, to show before
    /// confirming them. Members without a public key are left out.
    pub async fn get_member_fingerprints(
        &self,
        organization_id: OrganizationId,
        organization_user_ids: Vec<OrganizationUserId>,
    ) -> Result<Vec<MemberFingerprint>, OrganizationUsersManagementError> {
        let rows = self
            .member_public_keys(organization_id, organization_user_ids)
            .await?;

        let mut fingerprints = Vec::new();
        for row in rows {
            let Some(key) = row.key else {
                continue;
            };

            let public_key = parse_public_key(&key)?;
            let fingerprint = Fingerprint::derive(
                FingerprintEntityType::User,
                require!(row.user_id),
                &public_key,
            )
            .map_err(CryptoIdentityError::from)?;

            fingerprints.push(MemberFingerprint {
                organization_user_id: OrganizationUserId::new(require!(row.id)),
                fingerprint,
            });
        }

        Ok(fingerprints)
    }

    /// Fetches the members' public keys again and encapsulates the organization key to each, to
    /// confirm them.
    ///
    /// Fails as a whole if any member's key is missing or does not match the fingerprint the admin
    /// confirmed.
    pub async fn wrap_organization_key(
        &self,
        organization_id: OrganizationId,
        members: Vec<MemberFingerprint>,
    ) -> Result<Vec<MemberKey>, OrganizationUsersManagementError> {
        let ids = members.iter().map(|m| m.organization_user_id).collect();
        let mut rows: HashMap<Uuid, OrganizationUserPublicKeyResponseModel> = HashMap::new();
        for row in self.member_public_keys(organization_id, ids).await? {
            rows.insert(require!(row.id), row);
        }

        let ctx = self.key_store.context();
        let mut keys = Vec::new();
        for member in members {
            let row = rows
                .remove(&member.organization_user_id.into())
                .ok_or(CryptoIdentityError::UntrustedPublicKey)?;
            let public_key = parse_public_key(&require!(row.key))?;

            // The key must be the one the admin saw the fingerprint of.
            verify_trust(
                FingerprintEntityType::User,
                require!(row.user_id),
                &public_key,
                &FingerprintTrust::ManuallyTrusted {
                    fingerprint: member.fingerprint,
                },
            )?;

            // Encapsulate inside the key store so the organization key never leaves it.
            let key = UnsignedSharedKey::encapsulate(
                SymmetricKeySlotId::Organization(organization_id),
                &public_key,
                &ctx,
            )?;

            keys.push(MemberKey {
                organization_user_id: member.organization_user_id,
                key,
            });
        }

        Ok(keys)
    }

    /// Sends invites to the given staged members, promoting them to invited and consuming a seat.
    ///
    /// Returns an `Err` if the entire request fails. Otherwise returns `Ok` containing success or
    /// failure information for each member.
    pub async fn send_staged_invites(
        &self,
        organization_id: OrganizationId,
        organization_user_ids: Vec<OrganizationUserId>,
    ) -> Result<Vec<OrganizationUserBulkResponse>, OrganizationUsersManagementError> {
        let response = self
            .api_configurations
            .api_client
            .organization_users_api()
            .send_invite_to_staged_users(
                organization_id.into(),
                Some(bulk_request(organization_user_ids)),
            )
            .await?;

        // A missing list is treated as empty, matching how the clients parse list responses.
        response
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|row| OrganizationUserBulkResponse::try_from(row).map_err(Into::into))
            .collect()
    }

    /// Re-sends the invitation email to the given invited members.
    ///
    /// Returns an `Err` if the entire request fails. Otherwise returns `Ok` containing success or
    /// failure information for each member.
    pub async fn bulk_reinvite(
        &self,
        organization_id: OrganizationId,
        organization_user_ids: Vec<OrganizationUserId>,
    ) -> Result<Vec<OrganizationUserBulkResponse>, OrganizationUsersManagementError> {
        let response = self
            .api_configurations
            .api_client
            .organization_users_api()
            .bulk_reinvite(
                organization_id.into(),
                Some(bulk_request(organization_user_ids)),
            )
            .await?;

        // A missing list is treated as empty, matching how the clients parse list responses.
        response
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|row| OrganizationUserBulkResponse::try_from(row).map_err(Into::into))
            .collect()
    }

    /// Gives the given members access to Secrets Manager.
    ///
    /// Returns an `Err` if the entire request fails. Otherwise returns `Ok` containing success or
    /// failure information for each member.
    pub async fn bulk_enable_secrets_manager(
        &self,
        organization_id: OrganizationId,
        organization_user_ids: Vec<OrganizationUserId>,
    ) -> Result<Vec<OrganizationUserBulkResponse>, OrganizationUsersManagementError> {
        let response = self
            .api_configurations
            .api_client
            .organization_users_api()
            .bulk_enable_secrets_manager_v_next(
                &Uuid::from(organization_id).to_string(),
                Some(bulk_request(organization_user_ids)),
            )
            .await?;

        // A missing list is treated as empty, matching how the clients parse list responses.
        response
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|row| OrganizationUserBulkResponse::try_from(row).map_err(Into::into))
            .collect()
    }

    /// Gives the given members access to Privileged Access Management.
    ///
    /// Returns an `Err` if the entire request fails. Otherwise returns `Ok` containing success or
    /// failure information for each member.
    pub async fn bulk_enable_pam(
        &self,
        organization_id: OrganizationId,
        organization_user_ids: Vec<OrganizationUserId>,
    ) -> Result<Vec<OrganizationUserBulkResponse>, OrganizationUsersManagementError> {
        let response = self
            .api_configurations
            .api_client
            .organization_users_api()
            .bulk_enable_pam_v_next(
                &Uuid::from(organization_id).to_string(),
                Some(bulk_request(organization_user_ids)),
            )
            .await?;

        // A missing list is treated as empty, matching how the clients parse list responses.
        response
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|row| OrganizationUserBulkResponse::try_from(row).map_err(Into::into))
            .collect()
    }

    /// Accepts a direct invitation to join an organization.
    pub async fn accept_direct_invite(
        &self,
        invite: DirectOrganizationInvite,
    ) -> Result<(), OrganizationUsersManagementError> {
        match invite {
            DirectOrganizationInvite::ExistingOrganization { .. } => {
                self.accept_existing_organization(invite).await
            }
            DirectOrganizationInvite::PendingOrganization { .. } => {
                self.accept_pending_organization(invite).await
            }
        }
    }

    /// Re-sends the invitation email to a single invited member.
    pub async fn reinvite(
        &self,
        organization_id: OrganizationId,
        organization_user_id: OrganizationUserId,
    ) -> Result<(), OrganizationUsersManagementError> {
        self.api_configurations
            .api_client
            .organization_users_api()
            .reinvite(organization_id.into(), organization_user_id.into())
            .await?;

        Ok(())
    }
}

impl OrganizationUsersManagementClient {
    /// Fetches the public keys of the given members.
    async fn member_public_keys(
        &self,
        organization_id: OrganizationId,
        organization_user_ids: Vec<OrganizationUserId>,
    ) -> Result<Vec<OrganizationUserPublicKeyResponseModel>, OrganizationUsersManagementError> {
        let response = self
            .api_configurations
            .api_client
            .organization_users_api()
            .user_public_keys(
                organization_id.into(),
                Some(bulk_request(organization_user_ids)),
            )
            .await?;

        Ok(response.data.unwrap_or_default())
    }

    /// Accepts an invite to an organization that has already been initialized.
    async fn accept_existing_organization(
        &self,
        _invite: DirectOrganizationInvite,
    ) -> Result<(), OrganizationUsersManagementError> {
        todo!("implemented in a follow-on ticket")
    }

    /// Accepts an invite to an organization that has not yet been initialized.
    async fn accept_pending_organization(
        &self,
        _invite: DirectOrganizationInvite,
    ) -> Result<(), OrganizationUsersManagementError> {
        todo!("implemented in a follow-on ticket")
    }
}

/// Builds the request body shared by the bulk member endpoints.
fn bulk_request(
    organization_user_ids: Vec<OrganizationUserId>,
) -> OrganizationUserBulkRequestModel {
    OrganizationUserBulkRequestModel::new(
        organization_user_ids.into_iter().map(Into::into).collect(),
    )
}

/// Extension trait exposing [`OrganizationUsersManagementClient`] on [`Client`].
pub trait OrganizationUsersManagementClientExt {
    /// Organization member administration operations.
    fn organization_users_management(&self) -> OrganizationUsersManagementClient;
}

impl OrganizationUsersManagementClientExt for Client {
    fn organization_users_management(&self) -> OrganizationUsersManagementClient {
        OrganizationUsersManagementClient::from_client(self)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_api_api::{
        apis::ApiClient,
        models::{
            OrganizationUserPublicKeyResponseModel,
            OrganizationUserPublicKeyResponseModelListResponseModel,
        },
    };
    use bitwarden_core::key_management::create_test_crypto_with_user_and_org_key;
    use bitwarden_crypto::{
        PrivateKey, PublicKeyEncryptionAlgorithm, SymmetricCryptoKey, SymmetricKeyAlgorithm,
    };
    use bitwarden_encoding::B64;

    use super::*;

    const ORGANIZATION: &str = "1bc9ac1e-f5cd-45a2-b7c5-0c4e6a1b5a5e";
    const ORGANIZATION_KEY: &str =
        "UY4B5N4DA4UisCNClgZtRr6VLy9ZF5BXXC7cDZRqourKi4ghEMgISbCsubvgCkHf5DZctQjVot11/vVvN9NNHQ==";
    const MEMBER: &str = "1c4d9d5a-0000-4000-8000-00000000000a";
    const MEMBER_USER: &str = "b1f1e1c0-1f1b-4c4a-9f1a-1a1b1c1d1e1f";
    const MEMBER_WITHOUT_KEY: &str = "1c4d9d5a-0000-4000-8000-00000000000b";

    fn org_id() -> OrganizationId {
        ORGANIZATION.parse().unwrap()
    }

    fn org_key() -> SymmetricCryptoKey {
        SymmetricCryptoKey::try_from(ORGANIZATION_KEY.to_string()).unwrap()
    }

    fn test_client(
        rows: Vec<OrganizationUserPublicKeyResponseModel>,
    ) -> OrganizationUsersManagementClient {
        let api_configurations = Arc::new(ApiConfigurations::from_api_client(
            ApiClient::new_mocked(move |mock| {
                mock.organization_users_api
                    .expect_user_public_keys()
                    .returning(move |_, _| {
                        Ok(OrganizationUserPublicKeyResponseModelListResponseModel {
                            object: None,
                            data: Some(rows.clone()),
                            continuation_token: None,
                        })
                    });
            }),
        ));
        let key_store = create_test_crypto_with_user_and_org_key(
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            org_id(),
            org_key(),
        );

        OrganizationUsersManagementClient {
            api_configurations,
            key_store,
        }
    }

    fn key_pair() -> (PrivateKey, String) {
        let private_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let der = private_key.to_public_key().to_der().unwrap();
        (private_key, B64::from(der.as_ref()).to_string())
    }

    fn confirmed(user_id: &str, private_key: &PrivateKey) -> MemberFingerprint {
        MemberFingerprint {
            organization_user_id: OrganizationUserId::new(MEMBER.parse().unwrap()),
            fingerprint: Fingerprint::derive(
                FingerprintEntityType::User,
                user_id.parse().unwrap(),
                &private_key.to_public_key(),
            )
            .unwrap(),
        }
    }

    fn row(id: &str, user_id: &str, key: Option<String>) -> OrganizationUserPublicKeyResponseModel {
        OrganizationUserPublicKeyResponseModel {
            object: None,
            id: Some(id.parse().unwrap()),
            user_id: Some(user_id.parse().unwrap()),
            key,
        }
    }

    #[tokio::test]
    async fn returns_the_fingerprint_of_each_member_with_a_key() {
        let public_key =
            PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1).to_public_key();
        let der = public_key.to_der().unwrap();
        let client = test_client(vec![
            row(
                MEMBER,
                MEMBER_USER,
                Some(B64::from(der.as_ref()).to_string()),
            ),
            row(MEMBER_WITHOUT_KEY, MEMBER_USER, None),
        ]);

        let fingerprints = client
            .get_member_fingerprints(
                OrganizationId::new_v4(),
                vec![
                    OrganizationUserId::new(MEMBER.parse().unwrap()),
                    OrganizationUserId::new(MEMBER_WITHOUT_KEY.parse().unwrap()),
                ],
            )
            .await
            .unwrap();

        assert_eq!(fingerprints.len(), 1);
        let member = &fingerprints[0];
        assert_eq!(
            member.organization_user_id,
            OrganizationUserId::new(MEMBER.parse().unwrap())
        );
        assert_eq!(
            member.fingerprint.entity_id,
            MEMBER_USER.parse::<Uuid>().unwrap()
        );
        assert_eq!(member.fingerprint.entity_type, FingerprintEntityType::User);
        assert_eq!(
            member.fingerprint.fingerprint_text,
            bitwarden_crypto::fingerprint(MEMBER_USER, &der).unwrap()
        );
    }

    #[tokio::test]
    async fn fails_on_a_malformed_key() {
        let client = test_client(vec![row(
            MEMBER,
            MEMBER_USER,
            Some("not a key".to_string()),
        )]);

        let result = client
            .get_member_fingerprints(
                OrganizationId::new_v4(),
                vec![OrganizationUserId::new(MEMBER.parse().unwrap())],
            )
            .await;

        assert!(matches!(
            result,
            Err(OrganizationUsersManagementError::CryptoIdentity(
                CryptoIdentityError::InvalidPublicKey
            ))
        ));
    }

    #[tokio::test]
    async fn wraps_the_organization_key_for_a_confirmed_member() {
        let (private_key, public_key) = key_pair();
        let client = test_client(vec![row(MEMBER, MEMBER_USER, Some(public_key))]);

        let keys = client
            .wrap_organization_key(org_id(), vec![confirmed(MEMBER_USER, &private_key)])
            .await
            .unwrap();

        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0].organization_user_id,
            OrganizationUserId::new(MEMBER.parse().unwrap())
        );
        #[allow(deprecated)]
        let shared = keys[0].key.decapsulate_key_unsigned(&private_key).unwrap();
        assert_eq!(shared, org_key());
    }

    #[tokio::test]
    async fn refuses_a_swapped_member_key() {
        let (confirmed_key, _) = key_pair();
        let (_, swapped) = key_pair();
        let client = test_client(vec![row(MEMBER, MEMBER_USER, Some(swapped))]);

        let result = client
            .wrap_organization_key(org_id(), vec![confirmed(MEMBER_USER, &confirmed_key)])
            .await;

        assert!(matches!(
            result,
            Err(OrganizationUsersManagementError::CryptoIdentity(
                CryptoIdentityError::UntrustedPublicKey
            ))
        ));
    }

    #[tokio::test]
    async fn refuses_a_fingerprint_of_another_user() {
        let (private_key, public_key) = key_pair();
        let client = test_client(vec![row(MEMBER, MEMBER_USER, Some(public_key))]);
        let other_user = "b1f1e1c0-1f1b-4c4a-9f1a-1a1b1c1d1e20";

        let result = client
            .wrap_organization_key(org_id(), vec![confirmed(other_user, &private_key)])
            .await;

        assert!(matches!(
            result,
            Err(OrganizationUsersManagementError::CryptoIdentity(
                CryptoIdentityError::UntrustedPublicKey
            ))
        ));
    }

    #[tokio::test]
    async fn refuses_a_member_the_server_no_longer_returns() {
        let (private_key, _) = key_pair();
        let client = test_client(vec![]);

        let result = client
            .wrap_organization_key(org_id(), vec![confirmed(MEMBER_USER, &private_key)])
            .await;

        assert!(matches!(
            result,
            Err(OrganizationUsersManagementError::CryptoIdentity(
                CryptoIdentityError::UntrustedPublicKey
            ))
        ));
    }
}
