//! Fingerprints of user and organization public keys, and the trust check before a key is shared.

use std::sync::Arc;

use bitwarden_core::{
    ApiError, Client, FromClient, MissingFieldError, NotAuthenticatedError, OrganizationId, UserId,
    client::{ApiConfigurations, FromClientPart},
    key_management::{KeySlotIds, PrivateKeySlotId},
    require,
};
use bitwarden_crypto::{CryptoError, KeyStore, PublicKey, SpkiPublicKeyBytes};
use bitwarden_encoding::B64;
use bitwarden_error::bitwarden_error;
use thiserror::Error;
use uuid::Uuid;

use crate::{Fingerprint, FingerprintEntityType, FingerprintTrust};

/// Errors returned by [`CryptoIdentityClient`].
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum CryptoIdentityError {
    /// The request to the server failed.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// The server response is missing the public key.
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    /// No user is signed in.
    #[error(transparent)]
    NotAuthenticated(#[from] NotAuthenticatedError),
    /// The key store has no user key pair, or the fingerprint could not be derived.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The server returned a public key that does not parse.
    #[error("The public key is invalid")]
    InvalidPublicKey,
    /// The public key does not match the trusted fingerprint, or the fingerprint names another
    /// entity.
    #[error("The public key is not trusted")]
    UntrustedPublicKey,
}

/// Fingerprints of user and organization public keys, and the trust check before a key is shared.
#[derive(Clone)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
#[bitwarden_ffi::wasm_object]
pub struct CryptoIdentityClient {
    pub(crate) client: Client,
    pub(crate) key_store: KeyStore<KeySlotIds>,
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

impl CryptoIdentityClient {
    /// Builds the client from the parts a feature client already holds.
    pub fn new(
        client: Client,
        key_store: KeyStore<KeySlotIds>,
        api_configurations: Arc<ApiConfigurations>,
    ) -> Self {
        Self {
            client,
            key_store,
            api_configurations,
        }
    }
}

// Implemented by hand, because `Client` is not a `FromClientPart` and the signed-in user's id
// comes from it.
impl FromClient for CryptoIdentityClient {
    fn from_client(client: &Client) -> Self {
        Self::new(
            client.clone(),
            FromClientPart::get_part(client),
            FromClientPart::get_part(client),
        )
    }
}

/// Extension trait exposing [`CryptoIdentityClient`] on [`Client`].
pub trait CryptoIdentityClientExt {
    /// Fingerprints of user and organization public keys.
    fn crypto_identity(&self) -> CryptoIdentityClient;
}

impl CryptoIdentityClientExt for Client {
    fn crypto_identity(&self) -> CryptoIdentityClient {
        CryptoIdentityClient::from_client(self)
    }
}

#[bitwarden_ffi::wasm_export]
#[cfg_attr(feature = "uniffi", uniffi::export(async_runtime = "tokio"))]
impl CryptoIdentityClient {
    /// Returns the fingerprint of the signed-in user's public key. Reads the key from the key
    /// store.
    pub fn own_fingerprint(&self) -> Result<Fingerprint, CryptoIdentityError> {
        let user_id = self
            .client
            .internal
            .get_user_id()
            .ok_or(NotAuthenticatedError)?;

        let public_key = self
            .key_store
            .context()
            .get_public_key(PrivateKeySlotId::UserPrivateKey)?;

        Ok(Fingerprint::derive(
            FingerprintEntityType::User,
            user_id.into(),
            &public_key,
        )?)
    }

    /// Fetches the user's public key from the server and returns its fingerprint.
    pub async fn user_fingerprint(
        &self,
        user_id: UserId,
    ) -> Result<Fingerprint, CryptoIdentityError> {
        self.fingerprint(FingerprintEntityType::User, user_id.into())
            .await
    }

    /// Fetches the organization's public key from the server and returns its fingerprint.
    pub async fn organization_fingerprint(
        &self,
        organization_id: OrganizationId,
    ) -> Result<Fingerprint, CryptoIdentityError> {
        self.fingerprint(FingerprintEntityType::Organization, organization_id.into())
            .await
    }
}

impl CryptoIdentityClient {
    /// Fetches the entity's public key from the server and returns its fingerprint.
    pub async fn fingerprint(
        &self,
        entity_type: FingerprintEntityType,
        entity_id: Uuid,
    ) -> Result<Fingerprint, CryptoIdentityError> {
        let public_key = self.fetch_public_key(entity_type, entity_id).await?;

        Ok(Fingerprint::derive(entity_type, entity_id, &public_key)?)
    }

    /// Fetches the entity's public key and returns it if it passes `trust`.
    ///
    /// A [`FingerprintTrust::ManuallyTrusted`] fingerprint must name the same entity and match the
    /// fetched key.
    pub async fn trusted_public_key(
        &self,
        entity_type: FingerprintEntityType,
        entity_id: Uuid,
        trust: &FingerprintTrust,
    ) -> Result<PublicKey, CryptoIdentityError> {
        let public_key = self.fetch_public_key(entity_type, entity_id).await?;
        verify_trust(entity_type, entity_id, &public_key, trust)?;

        Ok(public_key)
    }

    /// Fetches the entity's public key from the server.
    async fn fetch_public_key(
        &self,
        entity_type: FingerprintEntityType,
        entity_id: Uuid,
    ) -> Result<PublicKey, CryptoIdentityError> {
        let api_client = &self.api_configurations.api_client;

        let public_key = match entity_type {
            FingerprintEntityType::User => {
                let response = api_client.users_api().get_public_key(entity_id).await?;
                require!(response.public_key)
            }
            FingerprintEntityType::Organization => {
                let response = api_client
                    .organizations_api()
                    .get_public_key(&entity_id.to_string())
                    .await?;
                require!(response.public_key)
            }
        };

        parse_public_key(&public_key)
    }
}

/// Checks a public key the caller fetched against `trust`.
///
/// For keys fetched in bulk, such as the keys of the members being confirmed. A
/// [`FingerprintTrust::ManuallyTrusted`] fingerprint must name the same entity and match the key.
pub fn verify_trust(
    entity_type: FingerprintEntityType,
    entity_id: Uuid,
    public_key: &PublicKey,
    trust: &FingerprintTrust,
) -> Result<(), CryptoIdentityError> {
    match trust {
        FingerprintTrust::ManuallyTrusted { fingerprint }
            if !fingerprint.matches(entity_type, entity_id, public_key) =>
        {
            Err(CryptoIdentityError::UntrustedPublicKey)
        }
        _ => Ok(()),
    }
}

/// Parses a base64 SPKI DER public key as the server returns it.
pub fn parse_public_key(public_key: &str) -> Result<PublicKey, CryptoIdentityError> {
    let der = public_key
        .parse::<B64>()
        .map_err(|_| CryptoIdentityError::InvalidPublicKey)?;

    PublicKey::from_der(&SpkiPublicKeyBytes::from(&der))
        .map_err(|_| CryptoIdentityError::InvalidPublicKey)
}

#[cfg(test)]
mod tests {
    use bitwarden_api_api::{
        apis::{ApiClient, ApiClientMock},
        models::{OrganizationPublicKeyResponseModel, UserKeyResponseModel},
    };
    use bitwarden_core::{
        client::test_accounts::test_bitwarden_com_account,
        key_management::create_test_crypto_with_user_key,
    };
    use bitwarden_crypto::{
        PrivateKey, PublicKeyEncryptionAlgorithm, SymmetricCryptoKey, SymmetricKeyAlgorithm,
    };

    use super::*;

    const USER_ID: &str = "b1f1e1c0-1f1b-4c4a-9f1a-1a1b1c1d1e1f";
    const ORGANIZATION_ID: &str = "0790758b-61d1-4a4d-9839-bf6e51bdf1f0";

    fn key_pair() -> (String, PublicKey) {
        let public_key =
            PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1).to_public_key();
        let b64 = B64::from(public_key.to_der().unwrap().as_ref()).to_string();
        (b64, public_key)
    }

    fn test_client(configure: impl FnOnce(&mut ApiClientMock)) -> CryptoIdentityClient {
        CryptoIdentityClient {
            client: Client::new_test(None),
            key_store: create_test_crypto_with_user_key(SymmetricCryptoKey::make(
                SymmetricKeyAlgorithm::Aes256CbcHmac,
            )),
            api_configurations: Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(configure),
            )),
        }
    }

    fn with_user_key(mock: &mut ApiClientMock, public_key: String) {
        mock.users_api.expect_get_public_key().returning(move |id| {
            Ok(UserKeyResponseModel {
                object: None,
                user_id: Some(id),
                public_key: Some(public_key.clone()),
            })
        });
    }

    fn with_organization_key(mock: &mut ApiClientMock, public_key: String) {
        mock.organizations_api
            .expect_get_public_key()
            .returning(move |_| {
                Ok(OrganizationPublicKeyResponseModel {
                    object: None,
                    public_key: Some(public_key.clone()),
                })
            });
    }

    #[tokio::test]
    async fn fingerprint_of_a_user_derives_from_the_fetched_key() {
        let (b64, public_key) = key_pair();
        let client = test_client(|mock| with_user_key(mock, b64));
        let user_id: Uuid = USER_ID.parse().unwrap();

        let fingerprint = client
            .fingerprint(FingerprintEntityType::User, user_id)
            .await
            .unwrap();

        assert_eq!(fingerprint.entity_id, user_id);
        assert_eq!(fingerprint.entity_type, FingerprintEntityType::User);
        assert_eq!(
            fingerprint.fingerprint_text,
            bitwarden_crypto::fingerprint(USER_ID, &public_key.to_der().unwrap()).unwrap()
        );
    }

    #[tokio::test]
    async fn fingerprint_of_an_organization_derives_from_the_fetched_key() {
        let (b64, public_key) = key_pair();
        let client = test_client(|mock| with_organization_key(mock, b64));
        let organization_id: Uuid = ORGANIZATION_ID.parse().unwrap();

        let fingerprint = client
            .fingerprint(FingerprintEntityType::Organization, organization_id)
            .await
            .unwrap();

        assert_eq!(fingerprint.entity_type, FingerprintEntityType::Organization);
        assert_eq!(
            fingerprint.fingerprint_text,
            bitwarden_crypto::fingerprint(ORGANIZATION_ID, &public_key.to_der().unwrap()).unwrap()
        );
    }

    #[tokio::test]
    async fn fingerprint_rejects_a_malformed_key() {
        let client = test_client(|mock| with_user_key(mock, "not a key".to_string()));

        let result = client
            .fingerprint(FingerprintEntityType::User, USER_ID.parse().unwrap())
            .await;

        assert!(matches!(result, Err(CryptoIdentityError::InvalidPublicKey)));
    }

    #[tokio::test]
    async fn own_fingerprint_derives_from_the_key_store() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let user_id: Uuid = client.internal.get_user_id().unwrap().into();
        let public_key = client
            .internal
            .get_key_store()
            .context()
            .get_public_key(PrivateKeySlotId::UserPrivateKey)
            .unwrap();

        let fingerprint = client.crypto_identity().own_fingerprint().unwrap();

        assert_eq!(fingerprint.entity_id, user_id);
        assert_eq!(fingerprint.entity_type, FingerprintEntityType::User);
        assert_eq!(
            fingerprint.fingerprint_text,
            bitwarden_crypto::fingerprint(&user_id.to_string(), &public_key.to_der().unwrap())
                .unwrap()
        );
    }

    #[test]
    fn own_fingerprint_needs_a_signed_in_user() {
        let client = test_client(|_| {});

        let result = client.own_fingerprint();

        assert!(matches!(
            result,
            Err(CryptoIdentityError::NotAuthenticated(_))
        ));
    }

    #[tokio::test]
    async fn trusted_public_key_accepts_the_confirmed_fingerprint() {
        let (b64, public_key) = key_pair();
        let client = test_client(|mock| with_user_key(mock, b64));
        let user_id: Uuid = USER_ID.parse().unwrap();
        let fingerprint =
            Fingerprint::derive(FingerprintEntityType::User, user_id, &public_key).unwrap();

        let trusted = client
            .trusted_public_key(
                FingerprintEntityType::User,
                user_id,
                &FingerprintTrust::ManuallyTrusted { fingerprint },
            )
            .await
            .unwrap();

        assert_eq!(trusted, public_key);
    }

    #[tokio::test]
    async fn trusted_public_key_rejects_a_swapped_key() {
        let (swapped, _) = key_pair();
        let (_, confirmed) = key_pair();
        let client = test_client(|mock| with_user_key(mock, swapped));
        let user_id: Uuid = USER_ID.parse().unwrap();
        let fingerprint =
            Fingerprint::derive(FingerprintEntityType::User, user_id, &confirmed).unwrap();

        let result = client
            .trusted_public_key(
                FingerprintEntityType::User,
                user_id,
                &FingerprintTrust::ManuallyTrusted { fingerprint },
            )
            .await;

        assert!(matches!(
            result,
            Err(CryptoIdentityError::UntrustedPublicKey)
        ));
    }

    #[tokio::test]
    async fn trusted_public_key_rejects_a_fingerprint_of_another_entity() {
        let (b64, public_key) = key_pair();
        let client = test_client(|mock| with_user_key(mock, b64));
        let other_user_id = Uuid::new_v4();
        let fingerprint =
            Fingerprint::derive(FingerprintEntityType::User, other_user_id, &public_key).unwrap();

        let result = client
            .trusted_public_key(
                FingerprintEntityType::User,
                USER_ID.parse().unwrap(),
                &FingerprintTrust::ManuallyTrusted { fingerprint },
            )
            .await;

        assert!(matches!(
            result,
            Err(CryptoIdentityError::UntrustedPublicKey)
        ));
    }

    #[tokio::test]
    async fn trusted_public_key_accepts_any_key_when_untrusted() {
        let (b64, public_key) = key_pair();
        let client = test_client(|mock| with_user_key(mock, b64));

        let trusted = client
            .trusted_public_key(
                FingerprintEntityType::User,
                USER_ID.parse().unwrap(),
                &FingerprintTrust::Untrusted,
            )
            .await
            .unwrap();

        assert_eq!(trusted, public_key);
    }
}
