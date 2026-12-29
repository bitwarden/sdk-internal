use std::sync::Arc;

use bitwarden_core::{FromClient, OrganizationId, client::ApiConfigurations};

use super::{error::GovernanceError, models::GatingGapView};
use crate::error::PamDecodeError;

/// Client for the PAM governance reads behind the Coverage page.
#[bitwarden_ffi::wasm_object]
#[derive(FromClient)]
pub struct GovernanceClient {
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

#[bitwarden_ffi::wasm_export]
impl GovernanceClient {
    /// Lists the organization's gating gaps: items an enabled access rule governs through one
    /// collection that stay reachable, ungoverned, through another. The whole list in one
    /// response, ordered by cipher id.
    pub async fn gating_gaps(
        &self,
        organization_id: OrganizationId,
    ) -> Result<Vec<GatingGapView>, GovernanceError> {
        let response = self
            .api_configurations
            .api_client
            .governance_api()
            .get_gating_gaps(organization_id.into())
            .await?;

        response
            .data
            .unwrap_or_default()
            .into_iter()
            .map(GatingGapView::try_from)
            .collect::<Result<_, PamDecodeError>>()
            .map_err(GovernanceError::from)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_api_api::{
        apis::ApiClient,
        models::{
            GovernanceGatingGapResponseModel, GovernanceGatingGapResponseModelListResponseModel,
        },
    };
    use bitwarden_vault::CipherId;
    use uuid::uuid;

    use super::*;

    fn org_id() -> OrganizationId {
        OrganizationId::new(uuid!("11111111-1111-1111-1111-111111111111"))
    }

    fn client(api_client: ApiClient) -> GovernanceClient {
        GovernanceClient {
            api_configurations: Arc::new(ApiConfigurations::from_api_client(api_client)),
        }
    }

    fn list(
        gaps: Option<Vec<GovernanceGatingGapResponseModel>>,
    ) -> GovernanceGatingGapResponseModelListResponseModel {
        let mut response = GovernanceGatingGapResponseModelListResponseModel::new();
        response.data = gaps;
        response
    }

    #[tokio::test]
    async fn gating_gaps_returns_views_for_the_organization() {
        let mut gap = GovernanceGatingGapResponseModel::new();
        gap.cipher_id = Some(uuid!("22222222-2222-2222-2222-222222222222"));
        gap.gated_collection_ids = Some(vec![uuid!("33333333-3333-3333-3333-333333333333")]);
        gap.ungated_collection_ids = Some(vec![uuid!("44444444-4444-4444-4444-444444444444")]);

        let api_client = ApiClient::new_mocked(move |mock| {
            mock.governance_api
                .expect_get_gating_gaps()
                .withf(|org_id| *org_id == uuid!("11111111-1111-1111-1111-111111111111"))
                .returning(move |_org_id| Ok(list(Some(vec![gap.clone()]))))
                .once();
        });

        let result = client(api_client).gating_gaps(org_id()).await.unwrap();

        assert_eq!(result.len(), 1);
        assert_eq!(
            result[0].cipher_id,
            CipherId::new(uuid!("22222222-2222-2222-2222-222222222222"))
        );
        assert_eq!(result[0].gated_collection_ids.len(), 1);
        assert_eq!(result[0].ungated_collection_ids.len(), 1);
    }

    #[tokio::test]
    async fn gating_gaps_returns_empty_when_the_server_sends_no_data() {
        let api_client = ApiClient::new_mocked(|mock| {
            mock.governance_api
                .expect_get_gating_gaps()
                .returning(|_org_id| Ok(list(None)))
                .once();
        });

        let result = client(api_client).gating_gaps(org_id()).await.unwrap();

        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn gating_gaps_fails_on_a_gap_without_a_cipher_id() {
        let api_client = ApiClient::new_mocked(|mock| {
            mock.governance_api
                .expect_get_gating_gaps()
                .returning(|_org_id| Ok(list(Some(vec![GovernanceGatingGapResponseModel::new()]))))
                .once();
        });

        let result = client(api_client).gating_gaps(org_id()).await;

        assert!(matches!(result, Err(GovernanceError::Decode(_))));
    }

    #[tokio::test]
    async fn gating_gaps_surfaces_a_server_refusal() {
        let api_client = ApiClient::new_mocked(|mock| {
            mock.governance_api
                .expect_get_gating_gaps()
                .returning(|_org_id| {
                    Err(bitwarden_api_api::apis::Error::Response(
                        bitwarden_api_api::apis::ResponseContent {
                            status: reqwest::StatusCode::FORBIDDEN,
                            message: "Forbidden".to_string(),
                        },
                    ))
                })
                .once();
        });

        let result = client(api_client).gating_gaps(org_id()).await;

        assert!(matches!(result, Err(GovernanceError::Api(_))));
    }
}
