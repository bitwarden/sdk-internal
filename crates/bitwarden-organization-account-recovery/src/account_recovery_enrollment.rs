//! Enrolling the signed-in member into their organization's account recovery, and withdrawing
//! them from it.
//!
//! Account recovery hands the organization a copy of the member's user key, encapsulated to the
//! organization's public key, so that an admin can reset the member's master password. The server
//! supplies that public key and can swap it, so a swapped key would hand the member's user key to
//! whoever holds the matching private key. The member therefore trusts the key before it is used:
//!
//! - [`AccountRecoveryEnrollmentTrust::ManuallyTrustedFingerprint`] carries the fingerprint phrase
//!   the member was shown and confirmed. [`AccountRecovery::make`] re-derives the phrase from the
//!   key the server returned and refuses to encapsulate if it differs.
//! - [`AccountRecoveryEnrollmentTrust::Untrusted`] skips the check. It exists only for V1 flows
//!   that show the member no prompt, such as auto-enrollment, and must not be used where a
//!   fingerprint can be shown.
//!
//! The server also verifies who is enrolling, through the single `masterPasswordHash` field of the
//! request. It accepts either a master password hash or a one-time code emailed to a member who
//! has no master password, so
//! [`AccountRecoveryEnrollmentVerification::Otp`] sends its code in that field unchanged, while
//! [`AccountRecoveryEnrollmentVerification::MasterPassword`] derives the hash from the member's KDF
//! settings and salt first.
//!
//! [`AccountRecoveryMemberClient::withdraw_from_account_recovery`] is the inverse: it posts
//! the same request with no reset password key, which clears the stored key and leaves the
//! organization unable to reset the member's password. It verifies nothing, because there is
//! nothing for a prover to gain. The request only ever removes the caller's own recovery key, and
//! the caller is already identified by the access token the request is authenticated with, so the
//! server does not require the member to re-prove their identity:
//!
//! - Nothing secret is disclosed. Enrollment verifies the member because it *shares* the user key,
//!   and a swapped organization public key would hand that key to an attacker. Withdrawal shares
//!   nothing — it deletes — so there is no key to misdirect and no public key to fetch or trust.
//! - The cost of an unauthorized withdrawal is availability, not confidentiality: the organization
//!   loses the ability to recover that member's account. The member can re-enroll, and the server
//!   re-enrolls or blocks members where policy requires account recovery.
//!
//! Withdrawal therefore needs no key store access, no verification, and no public key fetch.

use bitwarden_api_api::models::OrganizationUserResetPasswordEnrollmentRequestModel;
use bitwarden_core::{
    NotAuthenticatedError, OrganizationId,
    key_management::{MasterPasswordAuthenticationData, SymmetricKeySlotId},
    require,
};
use bitwarden_crypto::PublicKey;
use bitwarden_encoding::B64;
use bitwarden_organization_crypto::{
    account_recovery::AccountRecovery,
    trust_proof::{FingerprintPhrase, TrustProof},
};

use crate::{AccountRecoveryMemberClient, AccountRecoveryMemberError};

/// How the member trusts the organization's public key when enrolling.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[bitwarden_ffi::wasm_record]
pub enum AccountRecoveryEnrollmentTrust {
    /// The member was shown and confirmed this fingerprint phrase.
    #[serde(rename_all = "camelCase")]
    ManuallyTrustedFingerprint {
        /// The words of the phrase, joined with `-`, exactly as the member saw them.
        fingerprint_phrase: String,
    },
    /// The organization's public key is not verified. Only for V1 flows that have no way to verify
    /// it, such as auto-enrollment.
    Untrusted,
}

/// How the member proves who they are when enrolling.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[bitwarden_ffi::wasm_record]
pub enum AccountRecoveryEnrollmentVerification {
    /// The member's master password.
    MasterPassword(String),
    /// A one-time code emailed to a member who has no master password.
    Otp(String),
}

#[bitwarden_ffi::wasm_export]
#[cfg_attr(feature = "uniffi", uniffi::export(async_runtime = "tokio"))]
impl AccountRecoveryMemberClient {
    /// Returns the fingerprint phrase of the organization's public key, to show to the member
    /// before they enroll into account recovery.
    ///
    /// The phrase is derived from the public key the server returned and the organization id, so
    /// a member who compares it against the phrase the organization publishes detects a swapped
    /// key. Pass the confirmed phrase back to [`Self::enroll_in_account_recovery`] through
    /// [`AccountRecoveryEnrollmentTrust::ManuallyTrustedFingerprint`].
    pub async fn get_organization_public_key_fingerprint(
        &self,
        organization_id: OrganizationId,
    ) -> Result<String, AccountRecoveryMemberError> {
        let public_key = self.fetch_organization_public_key(organization_id).await?;

        Ok(
            bitwarden_crypto::calculate_fingerprint(&organization_id.to_string(), &public_key)?
                .to_string(),
        )
    }

    /// Enrolls the signed-in member into the organization's account recovery.
    ///
    /// Encapsulates the member's user key to the organization's public key and posts it, together
    /// with the member's verification, to the server. The key store must be unlocked, because the
    /// member's user key is the key being shared.
    pub async fn enroll_in_account_recovery(
        &self,
        organization_id: OrganizationId,
        verification: AccountRecoveryEnrollmentVerification,
        trust: AccountRecoveryEnrollmentTrust,
    ) -> Result<(), AccountRecoveryMemberError> {
        let user_id = self
            .client
            .internal
            .get_user_id()
            .ok_or(NotAuthenticatedError)?;

        let organization_public_key = self.fetch_organization_public_key(organization_id).await?;

        // The server verifies a one-time code as it is, so only a master password needs the KDF
        // settings and salt that the member unlocked with.
        let master_password_hash = match verification {
            AccountRecoveryEnrollmentVerification::Otp(otp) => otp,
            AccountRecoveryEnrollmentVerification::MasterPassword(password) => {
                let unlock_data = self
                    .client
                    .km_state_bridge()
                    .get_masterpassword_unlock_data()
                    .await
                    .ok_or(AccountRecoveryMemberError::MissingMasterPasswordUnlockData)?;

                MasterPasswordAuthenticationData::derive(
                    &password,
                    &unlock_data.kdf,
                    &unlock_data.salt,
                )?
                .master_password_authentication_hash
                .to_string()
            }
        };

        // The key store context is not `Send`, so it is confined to this synchronous scope and
        // yields the owned request payload posted after the `await` below.
        let (reset_password_key, reset_password_key_contained_key_id) = {
            let ctx = self.key_store.context();

            let account_recovery = match trust {
                AccountRecoveryEnrollmentTrust::ManuallyTrustedFingerprint {
                    fingerprint_phrase,
                } => AccountRecovery::make(
                    SymmetricKeySlotId::User,
                    &organization_public_key,
                    &TrustProof::ManuallyTrustedFingerprint(FingerprintPhrase {
                        fingerprint_material: organization_id.into(),
                        phrase: fingerprint_phrase,
                    }),
                    &ctx,
                )?,
                AccountRecoveryEnrollmentTrust::Untrusted => AccountRecovery::make_untrusted(
                    SymmetricKeySlotId::User,
                    &organization_public_key,
                    &ctx,
                )?,
            };

            (
                String::from(&account_recovery),
                ctx.get_symmetric_key_id(SymmetricKeySlotId::User),
            )
        };

        self.api_configurations
            .api_client
            .organization_users_api()
            .put_reset_password_enrollment(
                organization_id.into(),
                user_id.into(),
                Some(OrganizationUserResetPasswordEnrollmentRequestModel {
                    reset_password_key: Some(reset_password_key),
                    reset_password_key_contained_key_id: reset_password_key_contained_key_id
                        .map(|key_id| key_id.to_string()),
                    master_password_hash: Some(master_password_hash),
                }),
            )
            .await?;

        Ok(())
    }

    /// Withdraws the signed-in member from the organization's account recovery.
    ///
    /// Posts the enrollment request with no reset password key, which clears the key the
    /// organization holds. The key store does not need to be unlocked, and the member is not asked
    /// to verify, because the request removes the caller's own key rather than sharing one.
    pub async fn withdraw_from_account_recovery(
        &self,
        organization_id: OrganizationId,
    ) -> Result<(), AccountRecoveryMemberError> {
        let user_id = self
            .client
            .internal
            .get_user_id()
            .ok_or(NotAuthenticatedError)?;

        self.api_configurations
            .api_client
            .organization_users_api()
            .put_reset_password_enrollment(
                organization_id.into(),
                user_id.into(),
                Some(OrganizationUserResetPasswordEnrollmentRequestModel {
                    // A request with no key is what the server reads as a withdrawal; sending an
                    // empty string would store an unusable key instead of removing it.
                    reset_password_key: None,
                    master_password_hash: None,
                    reset_password_key_contained_key_id: None,
                }),
            )
            .await?;

        Ok(())
    }
}

impl AccountRecoveryMemberClient {
    /// Fetches the organization's public key from the server and parses it.
    ///
    /// The returned key is whatever the server supplied, and is not verified here. Before it
    /// encapsulates the member's user key, [`Self::enroll_in_account_recovery`] passes it through a
    /// [`TrustProof`]. [`Self::get_organization_public_key_fingerprint`] instead derives the
    /// fingerprint phrase from it, which is how the member comes to trust it in the first place.
    async fn fetch_organization_public_key(
        &self,
        organization_id: OrganizationId,
    ) -> Result<PublicKey, AccountRecoveryMemberError> {
        let response = self
            .api_configurations
            .api_client
            .organizations_api()
            .get_public_key(&organization_id.to_string())
            .await?;

        let public_key = require!(response.public_key)
            .parse::<B64>()
            .map_err(|_| AccountRecoveryMemberError::InvalidOrganizationPublicKey)?;

        PublicKey::from_encoded(public_key.as_bytes())
            .map_err(|_| AccountRecoveryMemberError::InvalidOrganizationPublicKey)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        str::FromStr,
        sync::{Arc, Mutex},
    };

    use bitwarden_api_api::apis::{ApiClient, ApiClientMock};
    use bitwarden_core::{
        Client, UserId,
        client::ApiConfigurations,
        key_management::{
            MasterPasswordUnlockData, create_test_crypto_with_user_key,
            state_bridge::test_support::InMemoryStateBridge,
        },
    };
    use bitwarden_crypto::{
        Kdf, PublicKeyEncryptionAlgorithm, SymmetricCryptoKey, SymmetricKeyAlgorithm,
        UnsignedSharedKey,
    };
    use bitwarden_organization_crypto::account_recovery::AccountRecoveryMakeError;

    use super::*;

    const TEST_USER_ID: &str = "b1f1e1c0-1f1b-4c4a-9f1a-1a1b1c1d1e1f";
    const TEST_SALT: &str = "test@bitwarden.com";

    /// Builds a key pair and returns its base64 SPKI public key alongside the parsed key, standing
    /// in for the organization key pair the server holds.
    fn organization_key_pair() -> (String, PublicKey) {
        organization_key_pair_with(PublicKeyEncryptionAlgorithm::RsaOaepSha1)
    }

    /// Same as [`organization_key_pair`], for the given algorithm.
    fn organization_key_pair_with(algorithm: PublicKeyEncryptionAlgorithm) -> (String, PublicKey) {
        let key_store = create_test_crypto_with_user_key(SymmetricCryptoKey::make(
            SymmetricKeyAlgorithm::Aes256CbcHmac,
        ));
        let mut ctx = key_store.context_mut();
        let private_key = ctx.make_private_key(algorithm);
        let public_key = ctx.get_public_key(private_key).unwrap();
        let encoded = public_key.to_encoded().unwrap();
        (B64::from(encoded).to_string(), public_key)
    }

    /// Builds a signed-in client whose key store holds a user key, with the given API mock.
    async fn test_client(
        public_key_b64: Option<String>,
        configure: impl FnOnce(&mut ApiClientMock),
    ) -> AccountRecoveryMemberClient {
        let client = Client::new_test(None);
        client
            .internal
            .init_user_id(UserId::new(TEST_USER_ID.parse().unwrap()))
            .await
            .unwrap();
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));

        let api_configurations = Arc::new(ApiConfigurations::from_api_client(
            ApiClient::new_mocked(|mock| {
                if let Some(public_key) = public_key_b64 {
                    mock.organizations_api
                        .expect_get_public_key()
                        .returning(move |_id| {
                            Ok(
                                bitwarden_api_api::models::OrganizationPublicKeyResponseModel {
                                    object: None,
                                    public_key: Some(public_key.clone()),
                                },
                            )
                        });
                }
                configure(mock);
            }),
        ));

        AccountRecoveryMemberClient {
            client,
            key_store: create_test_crypto_with_user_key(SymmetricCryptoKey::make(
                SymmetricKeyAlgorithm::Aes256CbcHmac,
            )),
            api_configurations,
        }
    }

    /// Builds a client with no signed-in user, for the paths that must refuse to act without one.
    fn test_client_without_user(
        configure: impl FnOnce(&mut ApiClientMock),
    ) -> AccountRecoveryMemberClient {
        AccountRecoveryMemberClient {
            client: Client::new_test(None),
            key_store: create_test_crypto_with_user_key(SymmetricCryptoKey::make(
                SymmetricKeyAlgorithm::Aes256CbcHmac,
            )),
            api_configurations: Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(configure),
            )),
        }
    }

    #[tokio::test]
    async fn test_fingerprint_matches_the_phrase_derived_from_the_key_and_organization_id() {
        let organization_id = OrganizationId::new_v4();
        let (public_key_b64, public_key) = organization_key_pair();
        let client = test_client(Some(public_key_b64), |_| {}).await;

        let phrase = client
            .get_organization_public_key_fingerprint(organization_id)
            .await
            .unwrap();

        // The phrase must be the one a member comparing against the organization's published
        // fingerprint would see, so it is derived independently here.
        assert_eq!(
            phrase,
            bitwarden_crypto::calculate_fingerprint(&organization_id.to_string(), &public_key)
                .unwrap()
                .to_string()
        );
    }

    #[tokio::test]
    async fn test_malformed_public_key_fails() {
        let client = test_client(Some("not base64!".to_string()), |_| {}).await;

        let result = client
            .get_organization_public_key_fingerprint(OrganizationId::new_v4())
            .await;

        assert!(matches!(
            result,
            Err(AccountRecoveryMemberError::InvalidOrganizationPublicKey)
        ));
    }

    #[tokio::test]
    async fn test_enroll_with_the_confirmed_fingerprint_posts_the_account_recovery_key() {
        let organization_id = OrganizationId::new_v4();
        let (public_key_b64, public_key) = organization_key_pair();
        let phrase =
            bitwarden_crypto::calculate_fingerprint(&organization_id.to_string(), &public_key)
                .unwrap()
                .to_string();

        let client = test_client(Some(public_key_b64), move |mock| {
            mock.organization_users_api
                .expect_put_reset_password_enrollment()
                .once()
                .withf(move |org_id, user_id, body| {
                    assert_eq!(*org_id, uuid::Uuid::from(organization_id));
                    assert_eq!(*user_id, uuid::uuid!(TEST_USER_ID));
                    let body = body.as_ref().unwrap();
                    // The posted key must be a real encapsulation of the member's user key.
                    assert!(
                        UnsignedSharedKey::from_str(body.reset_password_key.as_ref().unwrap())
                            .is_ok()
                    );
                    true
                })
                .returning(|_, _, _| Ok(()));
        })
        .await;

        client
            .enroll_in_account_recovery(
                organization_id,
                AccountRecoveryEnrollmentVerification::Otp("123456".to_string()),
                AccountRecoveryEnrollmentTrust::ManuallyTrustedFingerprint {
                    fingerprint_phrase: phrase,
                },
            )
            .await
            .unwrap();
    }

    /// The fingerprint shown for a composite organization key is accepted on enrollment.
    #[tokio::test]
    async fn test_enroll_with_a_composite_organization_key() {
        let organization_id = OrganizationId::new_v4();
        let (public_key_b64, public_key) =
            organization_key_pair_with(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);

        let client = test_client(Some(public_key_b64), move |mock| {
            mock.organization_users_api
                .expect_put_reset_password_enrollment()
                .once()
                .withf(move |_, _, body| {
                    let reset_password_key: UnsignedSharedKey = body
                        .as_ref()
                        .unwrap()
                        .reset_password_key
                        .as_ref()
                        .unwrap()
                        .parse()
                        .unwrap();
                    reset_password_key.encrypted_by_key_id().unwrap() == Some(public_key.key_id())
                })
                .returning(|_, _, _| Ok(()));
        })
        .await;

        let fingerprint_phrase = client
            .get_organization_public_key_fingerprint(organization_id)
            .await
            .unwrap();
        client
            .enroll_in_account_recovery(
                organization_id,
                AccountRecoveryEnrollmentVerification::Otp("123456".to_string()),
                AccountRecoveryEnrollmentTrust::ManuallyTrustedFingerprint { fingerprint_phrase },
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_enroll_posts_the_key_id_of_the_user_key() {
        let organization_id = OrganizationId::new_v4();
        let (public_key_b64, _) = organization_key_pair();
        let posted_key_id = Arc::new(Mutex::new(None::<String>));
        let captured_key_id = posted_key_id.clone();

        let client = test_client(Some(public_key_b64), move |mock| {
            mock.organization_users_api
                .expect_put_reset_password_enrollment()
                .once()
                .withf(move |_, _, body| {
                    *captured_key_id.lock().unwrap() = body
                        .as_ref()
                        .unwrap()
                        .reset_password_key_contained_key_id
                        .clone();
                    true
                })
                .returning(|_, _, _| Ok(()));
        })
        .await;

        client
            .enroll_in_account_recovery(
                organization_id,
                AccountRecoveryEnrollmentVerification::Otp("123456".to_string()),
                AccountRecoveryEnrollmentTrust::Untrusted,
            )
            .await
            .unwrap();

        let user_key_id = client
            .key_store
            .context()
            .get_symmetric_key_id(SymmetricKeySlotId::User)
            .unwrap();
        assert_eq!(
            posted_key_id.lock().unwrap().as_deref(),
            Some(user_key_id.to_string().as_str())
        );
    }

    #[tokio::test]
    async fn test_otp_is_sent_in_the_master_password_hash_field_unchanged() {
        let organization_id = OrganizationId::new_v4();
        let (public_key_b64, _) = organization_key_pair();

        let client = test_client(Some(public_key_b64), |mock| {
            mock.organization_users_api
                .expect_put_reset_password_enrollment()
                .once()
                .withf(|_, _, body| {
                    // The server verifies a one-time code through the same field as the master
                    // password hash, so it must arrive verbatim.
                    assert_eq!(
                        body.as_ref().unwrap().master_password_hash.as_deref(),
                        Some("123456")
                    );
                    true
                })
                .returning(|_, _, _| Ok(()));
        })
        .await;

        client
            .enroll_in_account_recovery(
                organization_id,
                AccountRecoveryEnrollmentVerification::Otp("123456".to_string()),
                AccountRecoveryEnrollmentTrust::Untrusted,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_master_password_is_hashed_with_the_members_kdf_and_salt() {
        let organization_id = OrganizationId::new_v4();
        let (public_key_b64, _) = organization_key_pair();
        let kdf = Kdf::PBKDF2 {
            iterations: 600_000.try_into().unwrap(),
        };
        let expected = MasterPasswordAuthenticationData::derive("password", &kdf, TEST_SALT)
            .unwrap()
            .master_password_authentication_hash
            .to_string();

        let client = test_client(Some(public_key_b64), move |mock| {
            mock.organization_users_api
                .expect_put_reset_password_enrollment()
                .once()
                .withf(move |_, _, body| {
                    // The plaintext password must never reach the server, only the derived hash.
                    let hash = body.as_ref().unwrap().master_password_hash.as_deref();
                    assert_eq!(hash, Some(expected.as_str()));
                    assert_ne!(hash, Some("password"));
                    true
                })
                .returning(|_, _, _| Ok(()));
        })
        .await;

        client
            .client
            .km_state_bridge()
            .set_masterpassword_unlock_data(&MasterPasswordUnlockData {
                kdf: kdf.clone(),
                master_key_wrapped_user_key: "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                    .parse()
                    .unwrap(),
                salt: TEST_SALT.to_string(),
                contained_key_id: None,
            })
            .await;

        client
            .enroll_in_account_recovery(
                organization_id,
                AccountRecoveryEnrollmentVerification::MasterPassword("password".to_string()),
                AccountRecoveryEnrollmentTrust::Untrusted,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_swapped_public_key_fails_without_sharing_the_user_key() {
        let organization_id = OrganizationId::new_v4();
        // The member confirmed the phrase of one key, but the server returns a different one.
        let (_, trusted_public_key) = organization_key_pair();
        let (swapped_public_key_b64, _) = organization_key_pair();
        let phrase = bitwarden_crypto::calculate_fingerprint(
            &organization_id.to_string(),
            &trusted_public_key,
        )
        .unwrap()
        .to_string();

        let client = test_client(Some(swapped_public_key_b64), |mock| {
            // Nothing may be posted: the user key must not reach a key the member did not confirm.
            mock.organization_users_api
                .expect_put_reset_password_enrollment()
                .never();
        })
        .await;

        let result = client
            .enroll_in_account_recovery(
                organization_id,
                AccountRecoveryEnrollmentVerification::Otp("123456".to_string()),
                AccountRecoveryEnrollmentTrust::ManuallyTrustedFingerprint {
                    fingerprint_phrase: phrase,
                },
            )
            .await;

        assert!(matches!(
            result,
            Err(AccountRecoveryMemberError::AccountRecoveryMake(
                AccountRecoveryMakeError::UntrustedPublicKey
            ))
        ));
    }

    #[tokio::test]
    async fn test_master_password_without_unlock_data_fails() {
        let (public_key_b64, _) = organization_key_pair();
        let client = test_client(Some(public_key_b64), |mock| {
            mock.organization_users_api
                .expect_put_reset_password_enrollment()
                .never();
        })
        .await;

        let result = client
            .enroll_in_account_recovery(
                OrganizationId::new_v4(),
                AccountRecoveryEnrollmentVerification::MasterPassword("password".to_string()),
                AccountRecoveryEnrollmentTrust::Untrusted,
            )
            .await;

        assert!(matches!(
            result,
            Err(AccountRecoveryMemberError::MissingMasterPasswordUnlockData)
        ));
    }

    #[tokio::test]
    async fn test_withdrawal_posts_an_empty_enrollment_request() {
        let client = test_client(None, |mock| {
            mock.organization_users_api
                .expect_put_reset_password_enrollment()
                .once()
                .withf(|_, _, body| {
                    // An absent key is what the server reads as a withdrawal. An empty string
                    // would store an unusable key instead of removing it. Removing the caller's
                    // own key needs no proof of identity, so no master password hash is posted.
                    assert_eq!(
                        *body,
                        Some(OrganizationUserResetPasswordEnrollmentRequestModel {
                            reset_password_key: None,
                            reset_password_key_contained_key_id: None,
                            master_password_hash: None,
                        })
                    );
                    true
                })
                .returning(|_, _, _| Ok(()));
        })
        .await;

        client
            .withdraw_from_account_recovery(OrganizationId::new_v4())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_withdrawal_targets_the_signed_in_member_in_the_given_organization() {
        let organization_id = OrganizationId::new_v4();

        let client = test_client(None, move |mock| {
            mock.organization_users_api
                .expect_put_reset_password_enrollment()
                .once()
                .withf(move |org_id, user_id, _| {
                    assert_eq!(*org_id, uuid::Uuid::from(organization_id));
                    // The member withdrawn must be the signed-in one, never a caller-supplied id.
                    assert_eq!(*user_id, uuid::uuid!(TEST_USER_ID));
                    true
                })
                .returning(|_, _, _| Ok(()));
        })
        .await;

        client
            .withdraw_from_account_recovery(organization_id)
            .await
            .unwrap();
    }

    /// Enrolling and then withdrawing must leave the organization holding no key: the second
    /// request has to clear what the first stored, rather than merely posting alongside it.
    #[tokio::test]
    async fn test_enrolling_then_withdrawing_leaves_the_organization_without_a_key() {
        let organization_id = OrganizationId::new_v4();
        let (public_key_b64, _) = organization_key_pair();
        // Both requests land here in order, so the pair can be asserted as a sequence.
        let posted = Arc::new(Mutex::new(Vec::new()));

        let recorded = posted.clone();
        let client = test_client(Some(public_key_b64), move |mock| {
            mock.organization_users_api
                .expect_put_reset_password_enrollment()
                .times(2)
                .returning(move |_, _, body| {
                    recorded
                        .lock()
                        .unwrap()
                        .push(body.as_ref().unwrap().clone());
                    Ok(())
                });
        })
        .await;

        client
            .enroll_in_account_recovery(
                organization_id,
                AccountRecoveryEnrollmentVerification::Otp("123456".to_string()),
                AccountRecoveryEnrollmentTrust::Untrusted,
            )
            .await
            .unwrap();

        client
            .withdraw_from_account_recovery(organization_id)
            .await
            .unwrap();

        let posted = posted.lock().unwrap();
        // Enrollment stored a real encapsulation of the user key...
        let enrolled = posted[0].reset_password_key.as_ref().unwrap();
        assert!(UnsignedSharedKey::from_str(enrolled).is_ok());
        // ...and withdrawal cleared it, rather than posting a second key alongside it.
        assert_eq!(posted[1].reset_password_key, None);
        assert_eq!(posted[1].master_password_hash, None);
    }

    #[tokio::test]
    async fn test_withdrawal_without_a_signed_in_member_fails() {
        let client = test_client_without_user(|mock| {
            // There is no member to withdraw, so nothing may be posted.
            mock.organization_users_api
                .expect_put_reset_password_enrollment()
                .never();
        });

        let result = client
            .withdraw_from_account_recovery(OrganizationId::new_v4())
            .await;

        assert!(matches!(
            result,
            Err(AccountRecoveryMemberError::NotAuthenticated(_))
        ));
    }
}
