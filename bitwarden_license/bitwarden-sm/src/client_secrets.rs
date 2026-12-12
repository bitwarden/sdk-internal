use crate::{
    SecretsManagerClient,
    error::SecretsManagerError,
    secrets::{
        SecretCreateRequest, SecretGetRequest, SecretIdentifiersByProjectRequest,
        SecretIdentifiersRequest, SecretIdentifiersResponse, SecretPutRequest, SecretResponse,
        SecretsDeleteRequest, SecretsDeleteResponse, SecretsGetRequest, SecretsResponse,
        SecretsSyncRequest, SecretsSyncResponse, create_secret, delete_secrets, get_secret,
        get_secrets_by_ids, list_secrets, list_secrets_by_project, sync_secrets, update_secret,
    },
};

#[allow(missing_docs)]
pub struct SecretsClient {
    client: SecretsManagerClient,
}

impl SecretsClient {
    #[allow(missing_docs)]
    pub fn new(client: SecretsManagerClient) -> Self {
        Self { client }
    }

    #[allow(missing_docs)]
    pub async fn get(
        &self,
        input: &SecretGetRequest,
    ) -> Result<SecretResponse, SecretsManagerError> {
        get_secret(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn get_by_ids(
        &self,
        input: SecretsGetRequest,
    ) -> Result<SecretsResponse, SecretsManagerError> {
        get_secrets_by_ids(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn create(
        &self,
        input: &SecretCreateRequest,
    ) -> Result<SecretResponse, SecretsManagerError> {
        create_secret(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn list(
        &self,
        input: &SecretIdentifiersRequest,
    ) -> Result<SecretIdentifiersResponse, SecretsManagerError> {
        list_secrets(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn list_by_project(
        &self,
        input: &SecretIdentifiersByProjectRequest,
    ) -> Result<SecretIdentifiersResponse, SecretsManagerError> {
        list_secrets_by_project(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn update(
        &self,
        input: &SecretPutRequest,
    ) -> Result<SecretResponse, SecretsManagerError> {
        update_secret(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn delete(
        &self,
        input: SecretsDeleteRequest,
    ) -> Result<SecretsDeleteResponse, SecretsManagerError> {
        delete_secrets(&self.client, input).await
    }

    #[allow(missing_docs)]
    pub async fn sync(
        &self,
        input: &SecretsSyncRequest,
    ) -> Result<SecretsSyncResponse, SecretsManagerError> {
        sync_secrets(&self.client, input).await
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::{ClientSettings, DeviceType, auth::login::AccessTokenLoginRequest};

    use crate::{
        SecretsManagerClient,
        secrets::{SecretCreateRequest, SecretGetRequest, SecretIdentifiersRequest},
    };

    async fn start_mock(
        mocks: Vec<wiremock::Mock>,
    ) -> (wiremock::MockServer, SecretsManagerClient) {
        let server = wiremock::MockServer::start().await;

        for mock in mocks {
            server.register(mock).await;
        }

        let settings = ClientSettings {
            identity_url: format!("http://{}/identity", server.address()),
            api_url: format!("http://{}/api", server.address()),
            user_agent: "Bitwarden Rust-SDK [TEST]".into(),
            device_type: DeviceType::SDK,
            device_identifier: None,
            bitwarden_client_version: None,
            bitwarden_package_type: None,
            ..Default::default()
        };

        (server, SecretsManagerClient::new(Some(settings)))
    }

    const ACCESS_TOKEN: &str = "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ==";
    const ACCESS_TOKEN_ORG: &str = "f4e44a7f-1190-432a-9d4a-af96013127cb";

    /// Identity response for [`ACCESS_TOKEN`], whose organization is [`ACCESS_TOKEN_ORG`].
    fn access_token_login_mock() -> wiremock::Mock {
        use wiremock::{Mock, ResponseTemplate, matchers};

        Mock::given(matchers::path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({
                    "access_token":"eyJhbGciOiJSUzI1NiIsImtpZCI6IjMwMURENkE1MEU4NEUxRDA5MUM4MUQzQjAwQkY5MDEwQzg1REJEOUFSUzI1NiIsInR5cCI6\
                    ImF0K2p3dCIsIng1dCI6Ik1CM1dwUTZFNGRDUnlCMDdBTC1RRU1oZHZabyJ9.eyJuYmYiOjE2NzUxMDM3ODEsImV4cCI6MTY3NTEwNzM4MSwiaXNzIjo\
                    iaHR0cDovL2xvY2FsaG9zdCIsImNsaWVudF9pZCI6ImVjMmMxZDQ2LTZhNGItNDc1MS1hMzEwLWFmOTYwMTMxN2YyZCIsInN1YiI6ImQzNDgwNGNhLTR\
                    mNmMtNDM5Mi04NmI3LWFmOTYwMTMxNzVkMCIsIm9yZ2FuaXphdGlvbiI6ImY0ZTQ0YTdmLTExOTAtNDMyYS05ZDRhLWFmOTYwMTMxMjdjYiIsImp0aSI\
                    6IjU3QUU0NzQ0MzIwNzk1RThGQkQ4MUIxNDA2RDQyNTQyIiwiaWF0IjoxNjc1MTAzNzgxLCJzY29wZSI6WyJhcGkuc2VjcmV0cyJdfQ.GRKYzqgJZHEE\
                    ZHsJkhVZH8zjYhY3hUvM4rhdV3FU10WlCteZdKHrPIadCUh-Oz9DxIAA2HfALLhj1chL4JgwPmZgPcVS2G8gk8XeBmZXowpVWJ11TXS1gYrM9syXbv9j\
                    0JUCdpeshH7e56WnlpVynyUwIum9hmYGZ_XJUfmGtlKLuNjYnawTwLEeR005uEjxq3qI1kti-WFnw8ciL4a6HLNulgiFw1dAvs4c7J0souShMfrnFO3g\
                    SOHff5kKD3hBB9ynDBnJQSFYJ7dFWHIjhqs0Vj-9h0yXXCcHvu7dVGpaiNjNPxbh6YeXnY6UWcmHLDtFYsG2BWcNvVD4-VgGxXt3cMhrn7l3fSYuo32Z\
                    Yk4Wop73XuxqF2fmfmBdZqGI1BafhENCcZw_bpPSfK2uHipfztrgYnrzwvzedz0rjFKbhDyrjzuRauX5dqVJ4ntPeT9g_I5n71gLxiP7eClyAx5RxdF6\
                    He87NwC8i-hLBhugIvLTiDj-Sk9HvMth6zaD0ebxd56wDjq8-CMG_WcgusDqNzKFHqWNDHBXt8MLeTgZAR2rQMIMFZqFgsJlRflbig8YewmNUA9wAU74\
                    TfxLY1foO7Xpg49vceB7C-PlvGi1VtX6F2i0tc_67lA5kWXnnKBPBUyspoIrmAUCwfms5nTTqA9xXAojMhRHAos_OdM",
                    "expires_in":3600,
                    "token_type":"Bearer",
                    "scope":"api.secrets",
                    "encrypted_payload":"2.E9fE8+M/VWMfhhim1KlCbQ==|eLsHR484S/tJbIkM6spnG/HP65tj9A6Tba7kAAvUp+rYuQmGLixiOCfMsqt5OvBctDfvvr/Aes\
                    Bu7cZimPLyOEhqEAjn52jF0eaI38XZfeOG2VJl0LOf60Wkfh3ryAMvfvLj3G4ZCNYU8sNgoC2+IQ==|lNApuCQ4Pyakfo/wwuuajWNaEX/2MW8/3rjXB/V7n+k="})
            ))
    }

    async fn login(client: &SecretsManagerClient) {
        let res = client
            .auth()
            .login_access_token(&AccessTokenLoginRequest {
                access_token: ACCESS_TOKEN.into(),
                state_file: None,
            })
            .await
            .unwrap();
        assert!(res.authenticated);
    }

    #[tokio::test]
    async fn test_access_token_login() {
        use wiremock::{Mock, ResponseTemplate, matchers};

        // Create the mock server with the necessary routes for this test
        let (_server, client) = start_mock(vec![
            access_token_login_mock(),
            Mock::given(matchers::path("/api/organizations/f4e44a7f-1190-432a-9d4a-af96013127cb/secrets"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({
                    "secrets":[{
                            "id":"15744a66-341a-4c62-af50-af960166b6bc",
                            "organizationId":"f4e44a7f-1190-432a-9d4a-af96013127cb",
                            "key":"2.pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==|Q6PkuT+KX/axrgN9ubD5Ajk2YNwxQkgs3WJM0S0wtG8=",
                            "creationDate":"2023-01-26T21:46:02.2182556Z",
                            "revisionDate":"2023-01-26T21:46:02.2182557Z"
                    }],
                    "projects":[],
                    "object":"SecretsWithProjectsList"
                })
            )),
            Mock::given(matchers::path("/api/secrets/15744a66-341a-4c62-af50-af960166b6bc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({
                    "id":"15744a66-341a-4c62-af50-af960166b6bc",
                    "organizationId":"f4e44a7f-1190-432a-9d4a-af96013127cb",
                    "key":"2.pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==|Q6PkuT+KX/axrgN9ubD5Ajk2YNwxQkgs3WJM0S0wtG8=",
                    "value":"2.Gl34n9JYABC7V21qHcBzHg==|c1Ds244pob7i+8+MXe4++w==|Shimz/qKMYZmzSFWdeBzFb9dFz7oF6Uv9oqkws7rEe0=",
                    "note":"2.Cn9ABJy7+WfR4uUHwdYepg==|+nbJyU/6hSknoa5dcEJEUg==|1DTp/ZbwGO3L3RN+VMsCHz8XDr8egn/M5iSitGGysPA=",
                    "creationDate":"2023-01-26T21:46:02.2182556Z",
                    "revisionDate":"2023-01-26T21:46:02.2182557Z",
                    "object":"secret"
                })
            ))
        ]).await;

        // Test the login is correct and we store the returned organization ID correctly
        login(&client).await;

        let organization_id = "f4e44a7f-1190-432a-9d4a-af96013127cb".try_into().unwrap();

        // Test that we can retrieve the list of secrets correctly
        let mut res = client
            .secrets()
            .list(&SecretIdentifiersRequest { organization_id })
            .await
            .unwrap();
        assert_eq!(res.data.len(), 1);

        // Test that given a secret ID we can get it's data
        let res = client
            .secrets()
            .get(&SecretGetRequest {
                id: res.data.remove(0).id,
            })
            .await
            .unwrap();
        assert_eq!(res.key, "TEST");
        assert_eq!(res.note, "TEST");
        assert_eq!(res.value, "TEST");
    }

    fn secret_model(
        organization_id: &str,
        key: &str,
        value: &str,
        note: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "id": "15744a66-341a-4c62-af50-af960166b6bc",
            "organizationId": organization_id,
            "key": key,
            "value": value,
            "note": note,
            "creationDate": "2023-01-26T21:46:02.2182556Z",
            "revisionDate": "2023-01-26T21:46:02.2182557Z",
            "object": "secret"
        })
    }

    fn create_request(organization_id: uuid::Uuid) -> SecretCreateRequest {
        SecretCreateRequest {
            organization_id,
            key: "TEST".into(),
            value: "TEST".into(),
            note: "TEST".into(),
            project_ids: None,
        }
    }

    #[tokio::test]
    async fn access_token_create_uses_the_token_organization() {
        use wiremock::{Mock, ResponseTemplate, matchers};

        let (server, client) = start_mock(vec![access_token_login_mock()]).await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path(format!(
                "/api/organizations/{ACCESS_TOKEN_ORG}/secrets"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(secret_model(
                ACCESS_TOKEN_ORG,
                "2.pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==|Q6PkuT+KX/axrgN9ubD5Ajk2YNwxQkgs3WJM0S0wtG8=",
                "2.Gl34n9JYABC7V21qHcBzHg==|c1Ds244pob7i+8+MXe4++w==|Shimz/qKMYZmzSFWdeBzFb9dFz7oF6Uv9oqkws7rEe0=",
                "2.Cn9ABJy7+WfR4uUHwdYepg==|+nbJyU/6hSknoa5dcEJEUg==|1DTp/ZbwGO3L3RN+VMsCHz8XDr8egn/M5iSitGGysPA=",
            )))
            .expect(1)
            .mount(&server)
            .await;

        login(&client).await;

        let res = client
            .secrets()
            .create(&create_request(uuid::Uuid::new_v4()))
            .await
            .unwrap();
        assert_eq!(res.organization_id.to_string(), ACCESS_TOKEN_ORG);
        assert_eq!(res.value, "TEST");
    }

    #[tokio::test]
    async fn create_without_access_token_uses_the_request_organization() {
        use bitwarden_core::{OrganizationId, key_management::SymmetricKeySlotId};
        use bitwarden_crypto::PrimitiveEncryptable;
        use wiremock::{Mock, ResponseTemplate, matchers};

        let (server, client) = start_mock(vec![]).await;
        let org = uuid::Uuid::new_v4();
        let slot = SymmetricKeySlotId::Organization(OrganizationId::new(org));
        let encrypted = {
            let mut ctx = client.client().internal.get_key_store().context_mut();
            let local = ctx.generate_symmetric_key();
            ctx.persist_symmetric_key(local, slot).unwrap();
            "TEST".encrypt(&mut ctx, slot).unwrap().to_string()
        };

        Mock::given(matchers::method("POST"))
            .and(matchers::path(format!("/api/organizations/{org}/secrets")))
            .respond_with(ResponseTemplate::new(200).set_body_json(secret_model(
                &org.to_string(),
                &encrypted,
                &encrypted,
                &encrypted,
            )))
            .expect(1)
            .mount(&server)
            .await;

        let res = client.secrets().create(&create_request(org)).await.unwrap();
        assert_eq!(res.organization_id, org);

        let other = uuid::Uuid::new_v4();
        let err = client
            .secrets()
            .create(&create_request(other))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            crate::error::SecretsManagerError::MissingOrganizationKey(id) if id == OrganizationId::new(other)
        ));
    }
}
