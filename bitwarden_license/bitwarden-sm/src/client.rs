//! Client for the Bitwarden Secrets Manager API

use std::sync::Arc;

use bitwarden_auth::token_management::SecretsManagerTokenHandler;
pub use bitwarden_core::ClientSettings;
use bitwarden_core::{
    DeviceType, OrganizationId, auth::auth_client::AuthClient, key_management::SymmetricKeySlotId,
};
use bitwarden_generators::GeneratorClientsExt;

use crate::{ProjectsClient, SecretsClient, error::SecretsManagerError};

#[cfg(feature = "member")]
mod member_login;
#[cfg(feature = "member")]
pub use member_login::*;

/// The main struct for interacting with the Secrets Manager service through the SM SDK.
#[derive(Clone)]
pub struct SecretsManagerClient {
    client: bitwarden_core::Client,
    token_handler: Arc<SecretsManagerTokenHandler>,
    #[cfg(feature = "member")]
    device_identifier: Option<String>,
}

impl SecretsManagerClient {
    /// Create a new SecretsManagerClient
    ///
    /// Secrets Manager always identifies itself to the server as [`DeviceType::SDK`]; any other
    /// `device_type` in `settings` is ignored.
    pub fn new(settings: Option<ClientSettings>) -> Self {
        let settings = settings.map(|settings| ClientSettings {
            device_type: DeviceType::SDK,
            ..settings
        });
        let token_handler = Arc::new(SecretsManagerTokenHandler::default());
        #[cfg(feature = "member")]
        let device_identifier = settings.as_ref().and_then(|s| s.device_identifier.clone());
        Self {
            client: bitwarden_core::Client::new_with_token_handler(settings, token_handler.clone()),
            token_handler,
            #[cfg(feature = "member")]
            device_identifier,
        }
    }

    /// Get access to the Projects API
    pub fn projects(&self) -> ProjectsClient {
        ProjectsClient::new(self.clone())
    }

    /// Get access to the Secrets API
    pub fn secrets(&self) -> SecretsClient {
        SecretsClient::new(self.clone())
    }

    /// Get access to the Auth API
    pub fn auth(&self) -> AuthClient {
        self.client.auth()
    }

    /// Get access to the Generators API
    pub fn generator(&self) -> bitwarden_generators::GeneratorClient {
        self.client.generator()
    }

    /// Get the Organization ID for the access token
    pub fn get_access_token_organization(&self) -> Option<OrganizationId> {
        self.token_handler.get_access_token_organization()
    }

    /// Returns the key slot of the organization's key if that key is loaded in the key store (by
    /// an access token login or a member login), and otherwise returns
    /// [`SecretsManagerError::MissingOrganizationKey`].
    pub(crate) fn require_org_key(
        &self,
        organization_id: OrganizationId,
    ) -> Result<SymmetricKeySlotId, SecretsManagerError> {
        let slot = SymmetricKeySlotId::Organization(organization_id);
        if self
            .client
            .internal
            .get_key_store()
            .context()
            .has_symmetric_key(slot)
        {
            Ok(slot)
        } else {
            Err(SecretsManagerError::MissingOrganizationKey(organization_id))
        }
    }

    pub(crate) fn client(&self) -> &bitwarden_core::Client {
        &self.client
    }
}
