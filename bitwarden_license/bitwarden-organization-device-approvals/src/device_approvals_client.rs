use std::sync::Arc;

use bitwarden_core::{
    Client, FromClient, OrganizationId, client::ApiConfigurations, key_management::KeySlotIds,
    require,
};
use bitwarden_crypto::KeyStore;

use crate::{OrganizationDeviceApprovalsError, PendingAdminDeviceRequestView};

/// Client for an organization admin's device approval operations.
#[derive(Clone, FromClient)]
#[bitwarden_ffi::wasm_object]
pub struct OrganizationDeviceApprovalsClient {
    pub(crate) key_store: KeyStore<KeySlotIds>,
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

#[bitwarden_ffi::wasm_export]
impl OrganizationDeviceApprovalsClient {
    /// Returns the organization's pending admin device requests, each with the fingerprint phrase
    /// worked out from the member's email and the device's public key.
    ///
    /// A malformed or invalid request is logged and skipped from the results.
    pub async fn list_pending_requests(
        &self,
        organization_id: OrganizationId,
    ) -> Result<Vec<PendingAdminDeviceRequestView>, OrganizationDeviceApprovalsError> {
        let response = self
            .api_configurations
            .api_client
            .organization_auth_requests_api()
            .get_pending_requests(organization_id.into())
            .await?;

        Ok(require!(response.data)
            .into_iter()
            .filter_map(|request| {
                // Logged by id only: the email and device details are personal data.
                let (id, organization_user_id) = (request.id, request.organization_user_id);
                PendingAdminDeviceRequestView::try_from(request)
                    .inspect_err(|error| {
                        tracing::warn!(
                            ?id,
                            ?organization_user_id,
                            "skipping malformed pending device request: {error}"
                        );
                    })
                    .ok()
            })
            .collect())
    }
}

/// Extension trait that exposes [`OrganizationDeviceApprovalsClient`] on [`Client`].
pub trait OrganizationDeviceApprovalsClientExt {
    /// Returns an [`OrganizationDeviceApprovalsClient`] backed by this client.
    fn device_approvals(&self) -> OrganizationDeviceApprovalsClient;
}

impl OrganizationDeviceApprovalsClientExt for Client {
    fn device_approvals(&self) -> OrganizationDeviceApprovalsClient {
        OrganizationDeviceApprovalsClient::from_client(self)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitwarden_api_api::{
        apis::ApiClient,
        models::{
            PendingOrganizationAuthRequestResponseModel,
            PendingOrganizationAuthRequestResponseModelListResponseModel,
        },
    };
    use bitwarden_core::{MissingFieldError, client::ApiConfigurations};
    use uuid::{Uuid, uuid};

    use super::*;
    use crate::models::tests::pending_request_response;

    const ORGANIZATION_ID: Uuid = uuid!("1bc9ac1e-f5aa-45f2-94bf-b181009709b8");

    fn client_with_api(api_client: ApiClient) -> OrganizationDeviceApprovalsClient {
        OrganizationDeviceApprovalsClient {
            key_store: KeyStore::default(),
            api_configurations: Arc::new(ApiConfigurations::from_api_client(api_client)),
        }
    }

    fn list_response(
        data: Option<Vec<PendingOrganizationAuthRequestResponseModel>>,
    ) -> PendingOrganizationAuthRequestResponseModelListResponseModel {
        PendingOrganizationAuthRequestResponseModelListResponseModel {
            object: None,
            data,
            continuation_token: None,
        }
    }

    fn client_returning(
        data: Option<Vec<PendingOrganizationAuthRequestResponseModel>>,
    ) -> OrganizationDeviceApprovalsClient {
        client_with_api(ApiClient::new_mocked(move |mock| {
            mock.organization_auth_requests_api
                .expect_get_pending_requests()
                .returning(move |_| Ok(list_response(data.clone())));
        }))
    }

    #[tokio::test]
    async fn returns_converted_requests_for_organization() {
        let client = client_with_api(ApiClient::new_mocked(|mock| {
            mock.organization_auth_requests_api
                .expect_get_pending_requests()
                .once()
                .returning(|org_id| {
                    assert_eq!(org_id, ORGANIZATION_ID);
                    Ok(list_response(Some(vec![pending_request_response()])))
                });
        }));

        let result = client
            .list_pending_requests(OrganizationId::new(ORGANIZATION_ID))
            .await
            .unwrap();

        assert_eq!(
            result,
            vec![PendingAdminDeviceRequestView::try_from(pending_request_response()).unwrap()]
        );
    }

    #[tokio::test]
    async fn returns_empty_list_when_no_pending_requests() {
        let client = client_returning(Some(vec![]));

        let result = client
            .list_pending_requests(OrganizationId::new(ORGANIZATION_ID))
            .await
            .unwrap();

        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn errors_when_response_data_missing() {
        let client = client_returning(None);

        let result = client
            .list_pending_requests(OrganizationId::new(ORGANIZATION_ID))
            .await;

        assert!(matches!(
            result,
            Err(OrganizationDeviceApprovalsError::MissingField(
                MissingFieldError("response.data")
            ))
        ));
    }

    #[tokio::test]
    async fn errors_when_api_call_fails() {
        let client = client_with_api(ApiClient::new_mocked(|mock| {
            mock.organization_auth_requests_api
                .expect_get_pending_requests()
                .returning(|_| Err(std::io::Error::other("Simulated error").into()));
        }));

        let result = client
            .list_pending_requests(OrganizationId::new(ORGANIZATION_ID))
            .await;

        assert!(matches!(
            result,
            Err(OrganizationDeviceApprovalsError::Api(_))
        ));
    }

    #[tokio::test]
    async fn skips_requests_that_fail_to_convert() {
        let mut invalid = pending_request_response();
        invalid.email = None;
        let client = client_returning(Some(vec![invalid, pending_request_response()]));

        let result = client
            .list_pending_requests(OrganizationId::new(ORGANIZATION_ID))
            .await
            .unwrap();

        assert_eq!(
            result,
            vec![PendingAdminDeviceRequestView::try_from(pending_request_response()).unwrap()]
        );
    }
}
