use bitwarden_api_api::models::OrganizationUserConfirmRequestModel;
use bitwarden_core::{ApiError, MissingFieldError, key_management::SymmetricKeySlotId, require};
use bitwarden_crypto::{CryptoError, UnsignedSharedKey};
use bitwarden_crypto_identity::{CryptoIdentityError, FingerprintEntityType, FingerprintTrust};
use bitwarden_error::bitwarden_error;
use thiserror::Error;

use crate::{EmergencyAccessClient, EmergencyAccessId};

/// Errors returned when confirming an emergency contact.
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum EmergencyAccessConfirmError {
    /// The request to the server failed.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// The emergency access has no grantee.
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    /// The grantee's public key could not be fetched, or does not pass `trust`.
    #[error(transparent)]
    CryptoIdentity(#[from] CryptoIdentityError),
    /// The user key could not be encapsulated to the grantee's public key.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

#[bitwarden_ffi::wasm_export]
impl EmergencyAccessClient {
    /// Shares the current user's user key with the grantee. Step 3 of the setup.
    ///
    /// Fetches the grantee's public key and checks it against `trust` before sharing.
    ///
    /// Called by the grantor.
    pub async fn confirm(
        &self,
        emergency_access_id: EmergencyAccessId,
        trust: FingerprintTrust,
    ) -> Result<(), EmergencyAccessConfirmError> {
        let emergency_access_api = self.api_configurations.api_client.emergency_access_api();

        let details = emergency_access_api.get(emergency_access_id.into()).await?;
        let grantee_id = require!(details.grantee_id);

        let grantee_public_key = self
            .crypto_identity
            .trusted_public_key(FingerprintEntityType::User, grantee_id, &trust)
            .await?;

        // Encapsulate inside the key store so the user key never leaves it.
        let key = UnsignedSharedKey::encapsulate(
            SymmetricKeySlotId::User,
            &grantee_public_key,
            &self.key_store.context(),
        )?;

        // The server reuses the organization confirm request model; only the key applies.
        let request = OrganizationUserConfirmRequestModel {
            key: key.to_string(),
            default_user_collection_name: None,
        };

        emergency_access_api
            .confirm(emergency_access_id.into(), Some(request))
            .await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use bitwarden_api_api::{
        apis::ApiClientMock,
        models::{EmergencyAccessGranteeDetailsResponseModel, UserKeyResponseModel},
    };
    use bitwarden_core::{
        Client,
        client::test_accounts::{test_bitwarden_com_account, test_bitwarden_com_account_v2},
        key_management::PrivateKeySlotId,
    };
    use bitwarden_crypto::PublicKey;
    use bitwarden_crypto_identity::{CryptoIdentityClientExt, Fingerprint};
    use bitwarden_encoding::B64;
    use uuid::Uuid;

    use super::*;
    use crate::{
        EmergencyAccessClientExt,
        test_support::{TEST_VECTOR_GRANTOR_KEY, api_error, is_test_id, test_client, test_id},
    };

    fn user_id_of(client: &Client) -> Uuid {
        client.internal.get_user_id().unwrap().into()
    }

    fn public_key_of(client: &Client) -> PublicKey {
        client
            .internal
            .get_key_store()
            .context()
            .get_public_key(PrivateKeySlotId::UserPrivateKey)
            .unwrap()
    }

    /// The fingerprint the grantor confirmed: the grantee's own fingerprint.
    fn confirmed_fingerprint(grantee: &Client) -> FingerprintTrust {
        FingerprintTrust::ManuallyTrusted {
            fingerprint: grantee.crypto_identity().own_fingerprint().unwrap(),
        }
    }

    /// Lists `grantee_id` as the grantee of the test emergency access, with `public_key`.
    fn serve_grantee(mock: &mut ApiClientMock, grantee_id: Uuid, public_key: &PublicKey) {
        let public_key = B64::from(public_key.to_der().unwrap().as_ref()).to_string();

        mock.emergency_access_api
            .expect_get()
            .withf(is_test_id)
            .returning(move |_| {
                Ok(EmergencyAccessGranteeDetailsResponseModel {
                    grantee_id: Some(grantee_id),
                    ..Default::default()
                })
            });
        mock.users_api
            .expect_get_public_key()
            .withf(move |id| *id == grantee_id)
            .returning(move |id| {
                Ok(UserKeyResponseModel {
                    object: None,
                    user_id: Some(id),
                    public_key: Some(public_key.clone()),
                })
            });
    }

    #[tokio::test]
    async fn shares_user_key_with_grantee() {
        let grantee = Client::init_test_account(test_bitwarden_com_account_v2()).await;
        let (grantee_id, grantee_key) = (user_id_of(&grantee), public_key_of(&grantee));

        let sent_key = Arc::new(Mutex::new(None));
        let captured = sent_key.clone();
        let grantor = test_client(test_bitwarden_com_account(), move |mock| {
            serve_grantee(mock, grantee_id, &grantee_key);
            mock.emergency_access_api
                .expect_confirm()
                .withf(|id, _| is_test_id(id))
                .returning(move |_, request| {
                    *captured.lock().unwrap() = request.map(|r| r.key);
                    Ok(())
                })
                .once();
        })
        .await;

        grantor
            .emergency_access()
            .confirm(test_id(), confirmed_fingerprint(&grantee))
            .await
            .unwrap();

        // The grantee decapsulates the same key as the recorded grantor key vector: the
        // grantor's user key.
        let sent_key: UnsignedSharedKey = sent_key.lock().unwrap().take().unwrap().parse().unwrap();
        let recorded_key: UnsignedSharedKey = TEST_VECTOR_GRANTOR_KEY.parse().unwrap();

        let key_store = grantee.internal.get_key_store();
        let mut ctx = key_store.context();
        let sent = sent_key
            .decapsulate(PrivateKeySlotId::UserPrivateKey, &mut ctx)
            .unwrap();
        let recorded = recorded_key
            .decapsulate(PrivateKeySlotId::UserPrivateKey, &mut ctx)
            .unwrap();

        #[allow(deprecated)]
        let (sent, recorded) = (
            ctx.dangerous_get_symmetric_key(sent).unwrap(),
            ctx.dangerous_get_symmetric_key(recorded).unwrap(),
        );
        assert_eq!(sent, recorded);
    }

    #[tokio::test]
    async fn refuses_a_swapped_grantee_key() {
        let grantee = Client::init_test_account(test_bitwarden_com_account_v2()).await;
        let grantee_id = user_id_of(&grantee);

        // The server serves the grantor's key in place of the grantee's.
        let attacker = Client::init_test_account(test_bitwarden_com_account()).await;
        let swapped_key = public_key_of(&attacker);

        let grantor = test_client(test_bitwarden_com_account(), move |mock| {
            serve_grantee(mock, grantee_id, &swapped_key);
            mock.emergency_access_api.expect_confirm().never();
        })
        .await;

        let result = grantor
            .emergency_access()
            .confirm(test_id(), confirmed_fingerprint(&grantee))
            .await;

        assert!(matches!(
            result,
            Err(EmergencyAccessConfirmError::CryptoIdentity(
                CryptoIdentityError::UntrustedPublicKey
            ))
        ));
    }

    #[tokio::test]
    async fn refuses_a_fingerprint_of_another_user() {
        let grantee = Client::init_test_account(test_bitwarden_com_account_v2()).await;
        let (grantee_id, grantee_key) = (user_id_of(&grantee), public_key_of(&grantee));

        let other_user = Fingerprint {
            entity_id: Uuid::new_v4(),
            ..grantee.crypto_identity().own_fingerprint().unwrap()
        };

        let grantor = test_client(test_bitwarden_com_account(), move |mock| {
            serve_grantee(mock, grantee_id, &grantee_key);
            mock.emergency_access_api.expect_confirm().never();
        })
        .await;

        let result = grantor
            .emergency_access()
            .confirm(
                test_id(),
                FingerprintTrust::ManuallyTrusted {
                    fingerprint: other_user,
                },
            )
            .await;

        assert!(matches!(
            result,
            Err(EmergencyAccessConfirmError::CryptoIdentity(
                CryptoIdentityError::UntrustedPublicKey
            ))
        ));
    }

    #[tokio::test]
    async fn fails_when_request_fails() {
        let grantee = Client::init_test_account(test_bitwarden_com_account_v2()).await;
        let (grantee_id, grantee_key) = (user_id_of(&grantee), public_key_of(&grantee));

        let grantor = test_client(test_bitwarden_com_account(), move |mock| {
            serve_grantee(mock, grantee_id, &grantee_key);
            mock.emergency_access_api
                .expect_confirm()
                .returning(|_, _| api_error())
                .once();
        })
        .await;

        let result = grantor
            .emergency_access()
            .confirm(test_id(), confirmed_fingerprint(&grantee))
            .await;

        assert!(matches!(result, Err(EmergencyAccessConfirmError::Api(_))));
    }
}
