//! Fetches the Key Connector key of a Key Connector account from the Key Connector of the
//! organization that manages the account.
//!
//! The server provides the Key Connector URL and the Key Connector-wrapped user key. The fetched
//! key must unwrap the wrapped user key to the user key of this client. Only the client holds the
//! user key, so a server without access to Key Connector cannot wrap it with a Key Connector key
//! of its own.

use bitwarden_api_api::models::{OrganizationUserType, ProfileResponseModel};
use bitwarden_core::{client::internal::InternalClient, key_management::SymmetricKeySlotId};
use bitwarden_crypto::{EncString, KeyConnectorKey};
use thiserror::Error;

use crate::key_rotation::fetch_key_connector_key;

/// The Key Connector key could not be fetched and verified.
#[derive(Debug, Error)]
pub(crate) enum FetchVerifiedKeyConnectorKeyError {
    /// The request to Key Connector failed, or Key Connector returned an invalid key.
    #[error("The Key Connector key could not be fetched")]
    Fetch,
    /// The fetched key does not unwrap the Key Connector-wrapped user key to the user key of this
    /// client.
    #[error("The Key Connector key could not be verified")]
    Verification,
}

/// Returns the Key Connector URL of the first organization with Key Connector enabled in which the
/// user is a member, and not an Owner or an Admin.
pub(crate) fn managing_organization_key_connector_url(
    profile: &ProfileResponseModel,
) -> Option<String> {
    profile
        .organizations
        .as_ref()?
        .iter()
        .find(|organization| {
            organization.key_connector_enabled == Some(true)
                && !matches!(
                    organization.r#type,
                    Some(OrganizationUserType::Owner | OrganizationUserType::Admin)
                )
        })?
        .key_connector_url
        .clone()
}

/// Fetches the Key Connector key from `key_connector_url`, and returns it if it unwraps
/// `key_connector_wrapped_user_key` to the user key of this client.
pub(crate) async fn fetch_verified_key_connector_key(
    client: &InternalClient,
    key_connector_url: &str,
    key_connector_wrapped_user_key: &EncString,
) -> Result<KeyConnectorKey, FetchVerifiedKeyConnectorKeyError> {
    let key_connector_api_client = client.get_key_connector_client(key_connector_url.to_owned());
    let key_connector_key = fetch_key_connector_key(&key_connector_api_client)
        .await
        .map_err(|_| FetchVerifiedKeyConnectorKeyError::Fetch)?;

    key_connector_key
        .unwrap_and_verify_user_key(
            key_connector_wrapped_user_key.clone(),
            SymmetricKeySlotId::User,
            &client.get_key_store().context(),
        )
        .map_err(|_| FetchVerifiedKeyConnectorKeyError::Verification)?;
    Ok(key_connector_key)
}

#[cfg(test)]
mod tests {
    use bitwarden_api_api::models::ProfileOrganizationResponseModel;
    use bitwarden_core::{Client, key_management::SymmetricKeySlotId};
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
    use bitwarden_encoding::B64;

    use super::*;

    const KEY_CONNECTOR_URL: &str = "https://key-connector.example.com";

    fn organization(
        r#type: OrganizationUserType,
        key_connector_enabled: bool,
    ) -> ProfileOrganizationResponseModel {
        ProfileOrganizationResponseModel {
            r#type: Some(r#type),
            key_connector_enabled: Some(key_connector_enabled),
            key_connector_url: key_connector_enabled.then(|| KEY_CONNECTOR_URL.to_string()),
            ..ProfileOrganizationResponseModel::default()
        }
    }

    fn profile(organizations: Vec<ProfileOrganizationResponseModel>) -> ProfileResponseModel {
        ProfileResponseModel {
            organizations: Some(organizations),
            ..ProfileResponseModel::default()
        }
    }

    #[test]
    fn test_managing_organization_key_connector_url_of_a_member_of_a_key_connector_organization_is_its_key_connector_url()
     {
        let profile = profile(vec![
            organization(OrganizationUserType::User, false),
            organization(OrganizationUserType::User, true),
        ]);

        assert_eq!(
            managing_organization_key_connector_url(&profile),
            Some(KEY_CONNECTOR_URL.to_string())
        );
    }

    #[test]
    fn test_managing_organization_key_connector_url_of_an_owner_or_admin_of_a_key_connector_organization_is_none()
     {
        let profile = profile(vec![
            organization(OrganizationUserType::Owner, true),
            organization(OrganizationUserType::Admin, true),
        ]);

        assert_eq!(managing_organization_key_connector_url(&profile), None);
    }

    /// An unlocked client with a user key.
    fn client() -> Client {
        let client = Client::new(None);
        #[allow(deprecated)]
        client
            .internal
            .get_key_store()
            .context_mut()
            .set_symmetric_key(
                SymmetricKeySlotId::User,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            )
            .expect("the context is mutable");
        client
    }

    /// The user key of `client`, wrapped with `key_connector_key`.
    fn wrapped_user_key(client: &Client, key_connector_key: &KeyConnectorKey) -> EncString {
        key_connector_key
            .wrap_user_key(
                SymmetricKeySlotId::User,
                &client.internal.get_key_store().context(),
            )
            .expect("the Key Connector key wraps the user key")
    }

    /// A Key Connector server that responds to the request for the user's key with `response`.
    async fn key_connector(response: wiremock::ResponseTemplate) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/user-keys"))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        server
    }

    fn key_response(key_connector_key: &KeyConnectorKey) -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(200).set_body_json(
            serde_json::json!({ "key": B64::from(key_connector_key.clone()).to_string() }),
        )
    }

    #[tokio::test]
    async fn test_fetch_verified_key_connector_key_that_unwraps_the_user_key_returns_it() {
        let client = client();
        let key_connector_key = KeyConnectorKey::make();
        let wrapped_user_key = wrapped_user_key(&client, &key_connector_key);
        let key_connector = key_connector(key_response(&key_connector_key)).await;

        let fetched = fetch_verified_key_connector_key(
            &client.internal,
            &key_connector.uri(),
            &wrapped_user_key,
        )
        .await
        .expect("the Key Connector key unwraps the user key");

        assert_eq!(fetched, key_connector_key);
    }

    #[tokio::test]
    async fn test_fetch_verified_key_connector_key_that_unwraps_another_key_fails_verification() {
        let client = client();
        let key_connector_key = KeyConnectorKey::make();
        let wrapped_other_key = key_connector_key
            .encrypt_user_key(&SymmetricCryptoKey::make(
                SymmetricKeyAlgorithm::Aes256CbcHmac,
            ))
            .expect("the Key Connector key wraps the other key");
        let key_connector = key_connector(key_response(&key_connector_key)).await;

        let result = fetch_verified_key_connector_key(
            &client.internal,
            &key_connector.uri(),
            &wrapped_other_key,
        )
        .await;

        assert!(matches!(
            result,
            Err(FetchVerifiedKeyConnectorKeyError::Verification)
        ));
    }

    #[tokio::test]
    async fn test_fetch_verified_key_connector_key_that_does_not_unwrap_the_wrapped_user_key_fails_verification()
     {
        let client = client();
        let wrapped_user_key = wrapped_user_key(&client, &KeyConnectorKey::make());
        let key_connector = key_connector(key_response(&KeyConnectorKey::make())).await;

        let result = fetch_verified_key_connector_key(
            &client.internal,
            &key_connector.uri(),
            &wrapped_user_key,
        )
        .await;

        assert!(matches!(
            result,
            Err(FetchVerifiedKeyConnectorKeyError::Verification)
        ));
    }

    #[tokio::test]
    async fn test_fetch_verified_key_connector_key_when_key_connector_fails_fails_to_fetch() {
        let client = client();
        let wrapped_user_key = wrapped_user_key(&client, &KeyConnectorKey::make());
        let key_connector = key_connector(wiremock::ResponseTemplate::new(500)).await;

        let result = fetch_verified_key_connector_key(
            &client.internal,
            &key_connector.uri(),
            &wrapped_user_key,
        )
        .await;

        assert!(matches!(
            result,
            Err(FetchVerifiedKeyConnectorKeyError::Fetch)
        ));
    }
}
