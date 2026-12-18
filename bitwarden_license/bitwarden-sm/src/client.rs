//! Client for the Bitwarden Secrets Manager API

use std::sync::Arc;

use bitwarden_auth::{
    AuthClientExt,
    oidc_exchange::{OidcLoginError, OidcLoginRequest},
    token_management::SecretsManagerTokenHandler,
};
pub use bitwarden_core::ClientSettings;
use bitwarden_core::{OrganizationId, auth::auth_client::AuthClient};
use bitwarden_generators::GeneratorClientsExt;

use crate::{ProjectsClient, SecretsClient};

/// The main struct for interacting with the Secrets Manager service through the SM SDK.
#[derive(Clone)]
pub struct SecretsManagerClient {
    client: bitwarden_core::Client,
    token_handler: Arc<SecretsManagerTokenHandler>,
}

impl SecretsManagerClient {
    /// Create a new SecretsManagerClient
    pub fn new(settings: Option<ClientSettings>) -> Self {
        let token_handler = Arc::new(SecretsManagerTokenHandler::default());
        Self {
            client: bitwarden_core::Client::new_with_token_handler(settings, token_handler.clone()),
            token_handler,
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

    /// Logs in with a decrypt-only key and a workload identity (OIDC) token.
    ///
    /// Everything stays in memory. The access token is renewed by repeating the exchange with a
    /// freshly read workload token.
    pub async fn login_oidc(&self, request: OidcLoginRequest) -> Result<(), OidcLoginError> {
        self.client.auth_new().login().login_oidc(request).await
    }

    /// Get access to the Generators API
    pub fn generator(&self) -> bitwarden_generators::GeneratorClient {
        self.client.generator()
    }

    /// Get the Organization ID for the access token
    pub fn get_access_token_organization(&self) -> Option<OrganizationId> {
        self.token_handler.get_access_token_organization()
    }

    pub(crate) fn client(&self) -> &bitwarden_core::Client {
        &self.client
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitwarden_sensitive_value::SensitiveString;

    use super::*;
    use crate::FileOidcTokenSource;

    #[tokio::test]
    async fn login_oidc_rejects_malformed_decrypt_key() {
        let client = SecretsManagerClient::new(None);
        let request = OidcLoginRequest {
            decrypt_key: SensitiveString::from("not-a-key"),
            token_source: Arc::new(FileOidcTokenSource::new("/nonexistent/token")),
        };

        let result = client.login_oidc(request).await;

        assert!(matches!(result, Err(OidcLoginError::InvalidKey(_))));
    }
}
