use crate::{
    Client,
    platform::{SecretVerificationRequest, UserApiKeyError, UserApiKeyResponse, get_user_api_key},
};

/// Wrapper for platform specific functionality.
pub struct PlatformClient {
    pub(crate) client: Client,
}

impl PlatformClient {
    /// Test function for performing API requests to fetch a users api key.
    pub async fn get_user_api_key(
        &mut self,
        input: SecretVerificationRequest,
    ) -> Result<UserApiKeyResponse, UserApiKeyError> {
        get_user_api_key(&self.client, &input).await
    }

    /// Access to state functionality.
    pub fn state(&self) -> super::StateClient {
        super::StateClient {
            client: self.client.clone(),
        }
    }
}

impl Client {
    /// Access to platform functionality.
    pub fn platform(&self) -> PlatformClient {
        PlatformClient {
            client: self.clone(),
        }
    }
}
