use crate::{
    SecretsManagerClient,
    access_policies::{
        AccessPolicies, AccessPoliciesGetRequest, AccessPoliciesPutRequest,
        PotentialGranteesRequest, PotentialGranteesResponse, get_access_policies,
        list_potential_grantees, put_access_policies,
    },
    access_tokens::{
        AccessTokenCreateRequest, AccessTokenCreateResponse, AccessTokensListRequest,
        AccessTokensResponse, AccessTokensRevokeRequest, AccessTokensRevokeResponse,
        create_access_token, list_access_tokens, revoke_access_tokens,
    },
    error::SecretsManagerError,
    machine_accounts::{
        MachineAccountCreateRequest, MachineAccountGetRequest, MachineAccountPutRequest,
        MachineAccountResponse, MachineAccountsDeleteRequest, MachineAccountsDeleteResponse,
        MachineAccountsListRequest, MachineAccountsResponse, create_machine_account,
        delete_machine_accounts, get_machine_account, list_machine_accounts,
        update_machine_account,
    },
};

impl SecretsManagerClient {
    /// Get access to the Machine Accounts API
    pub fn machine_accounts(&self) -> MachineAccountsClient {
        MachineAccountsClient {
            client: self.clone(),
        }
    }

    /// Get access to the Access Tokens API
    pub fn access_tokens(&self) -> AccessTokensClient {
        AccessTokensClient {
            client: self.clone(),
        }
    }

    /// Get access to the Access Policies API
    pub fn access_policies(&self) -> AccessPoliciesClient {
        AccessPoliciesClient {
            client: self.clone(),
        }
    }
}

/// Manages machine accounts.
pub struct MachineAccountsClient {
    client: SecretsManagerClient,
}

impl MachineAccountsClient {
    #[allow(missing_docs)]
    pub async fn create(
        &self,
        input: &MachineAccountCreateRequest,
    ) -> Result<MachineAccountResponse, SecretsManagerError> {
        create_machine_account(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn get(
        &self,
        input: &MachineAccountGetRequest,
    ) -> Result<MachineAccountResponse, SecretsManagerError> {
        get_machine_account(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn list(
        &self,
        input: &MachineAccountsListRequest,
    ) -> Result<MachineAccountsResponse, SecretsManagerError> {
        list_machine_accounts(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn update(
        &self,
        input: &MachineAccountPutRequest,
    ) -> Result<MachineAccountResponse, SecretsManagerError> {
        update_machine_account(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn delete(
        &self,
        input: MachineAccountsDeleteRequest,
    ) -> Result<MachineAccountsDeleteResponse, SecretsManagerError> {
        delete_machine_accounts(&self.client, input).await
    }
}

/// Mints, lists and revokes machine account access tokens.
pub struct AccessTokensClient {
    client: SecretsManagerClient,
}

impl AccessTokensClient {
    #[allow(missing_docs)]
    pub async fn create(
        &self,
        input: &AccessTokenCreateRequest,
    ) -> Result<AccessTokenCreateResponse, SecretsManagerError> {
        create_access_token(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn list(
        &self,
        input: &AccessTokensListRequest,
    ) -> Result<AccessTokensResponse, SecretsManagerError> {
        list_access_tokens(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn revoke(
        &self,
        input: &AccessTokensRevokeRequest,
    ) -> Result<AccessTokensRevokeResponse, SecretsManagerError> {
        revoke_access_tokens(&self.client, input).await
    }
}

/// Reads and replaces access policies.
pub struct AccessPoliciesClient {
    client: SecretsManagerClient,
}

impl AccessPoliciesClient {
    #[allow(missing_docs)]
    pub async fn get(
        &self,
        input: &AccessPoliciesGetRequest,
    ) -> Result<AccessPolicies, SecretsManagerError> {
        get_access_policies(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn put(
        &self,
        input: &AccessPoliciesPutRequest,
    ) -> Result<AccessPolicies, SecretsManagerError> {
        put_access_policies(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn potential_grantees(
        &self,
        input: &PotentialGranteesRequest,
    ) -> Result<PotentialGranteesResponse, SecretsManagerError> {
        list_potential_grantees(&self.client, input).await
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use bitwarden_core::{OrganizationId, key_management::SymmetricKeySlotId};
    use bitwarden_crypto::{Decryptable, EncString, PrimitiveEncryptable};
    use uuid::Uuid;
    use wiremock::MockServer;

    use crate::{ClientSettings, SecretsManagerClient};

    /// A client pointed at `server` whose key store holds a random key for `org`.
    pub(crate) fn client_with_org_key(server: &MockServer, org: Uuid) -> SecretsManagerClient {
        let client = SecretsManagerClient::new(Some(ClientSettings {
            api_url: server.uri(),
            identity_url: server.uri(),
            ..Default::default()
        }));
        {
            let mut ctx = client.client().internal.get_key_store().context_mut();
            let local = ctx.generate_symmetric_key();
            ctx.persist_symmetric_key(local, org_slot(org))
                .expect("key persists");
        }
        client
    }

    fn org_slot(org: Uuid) -> SymmetricKeySlotId {
        SymmetricKeySlotId::Organization(OrganizationId::new(org))
    }

    pub(crate) fn encrypt(client: &SecretsManagerClient, org: Uuid, value: &str) -> String {
        let mut ctx = client.client().internal.get_key_store().context();
        value
            .encrypt(&mut ctx, org_slot(org))
            .expect("encrypts")
            .to_string()
    }

    pub(crate) fn decrypt(client: &SecretsManagerClient, org: Uuid, value: &str) -> String {
        let mut ctx = client.client().internal.get_key_store().context();
        value
            .parse::<EncString>()
            .expect("valid EncString")
            .decrypt(&mut ctx, org_slot(org))
            .expect("decrypts")
    }
}
