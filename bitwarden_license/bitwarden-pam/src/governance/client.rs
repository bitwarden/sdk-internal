use std::sync::Arc;

use bitwarden_core::{FromClient, OrganizationId, client::ApiConfigurations};

use super::{error::GovernanceError, models::GovernanceSummaryView};

/// Client for PAM governance reporting.
///
/// Reads require an Owner, an Admin, or a Custom user who can access reports; the server answers
/// anyone else with `403`. A `404` means the PAM feature or the organization's plan does not
/// enable governance reporting. Both surface unchanged as [`Api`](GovernanceError::Api).
#[bitwarden_ffi::wasm_object]
#[derive(FromClient)]
pub struct GovernanceClient {
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

#[bitwarden_ffi::wasm_export]
impl GovernanceClient {
    /// Retrieves the organization's governance summary: how many shared collections and items
    /// are gated by access rules, and how many rules are enabled.
    pub async fn get_summary(
        &self,
        organization_id: OrganizationId,
    ) -> Result<GovernanceSummaryView, GovernanceError> {
        let response = self
            .api_configurations
            .api_client
            .governance_api()
            .get_summary(organization_id.into())
            .await?;

        GovernanceSummaryView::try_from(response)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_api_api::{
        apis::ApiClient,
        models::{
            GovernanceCollectionCountsModel, GovernanceItemCountsModel, GovernanceRuleCountsModel,
            GovernanceSummaryResponseModel,
        },
    };
    use uuid::uuid;

    use super::*;
    use crate::governance::models::{
        GovernanceCollectionCounts, GovernanceItemCounts, GovernanceRuleCounts,
    };

    fn org_id() -> OrganizationId {
        OrganizationId::new(uuid!("11111111-1111-1111-1111-111111111111"))
    }

    fn client(api_client: ApiClient) -> GovernanceClient {
        GovernanceClient {
            api_configurations: Arc::new(ApiConfigurations::from_api_client(api_client)),
        }
    }

    /// The example response from the server contract.
    fn sample_response() -> GovernanceSummaryResponseModel {
        GovernanceSummaryResponseModel {
            object: Some("governanceSummary".to_string()),
            collections: Some(Box::new(GovernanceCollectionCountsModel {
                total: Some(3),
                gated: Some(1),
                ungated: Some(2),
            })),
            items: Some(Box::new(GovernanceItemCountsModel {
                total: Some(9),
                gated: Some(4),
                ungated: Some(5),
                gapped: Some(2),
            })),
            rules: Some(Box::new(GovernanceRuleCountsModel { enabled: Some(2) })),
        }
    }

    async fn get_summary_with(
        response: GovernanceSummaryResponseModel,
    ) -> Result<GovernanceSummaryView, GovernanceError> {
        let organization_id = org_id();
        let api_client = ApiClient::new_mocked(move |mock| {
            mock.governance_api
                .expect_get_summary()
                .withf(move |id| *id == uuid::Uuid::from(organization_id))
                .returning(move |_org_id| Ok(response.clone()))
                .once();
        });

        client(api_client).get_summary(organization_id).await
    }

    type Mutation = fn(&mut GovernanceSummaryResponseModel);

    #[tokio::test]
    async fn get_summary_returns_view() {
        let result = get_summary_with(sample_response()).await.unwrap();

        assert_eq!(
            result,
            GovernanceSummaryView {
                collections: GovernanceCollectionCounts {
                    total: 3,
                    gated: 1,
                    ungated: 2,
                },
                items: GovernanceItemCounts {
                    total: 9,
                    gated: 4,
                    ungated: 5,
                    gapped: 2,
                },
                rules: GovernanceRuleCounts { enabled: 2 },
            }
        );
    }

    #[tokio::test]
    async fn get_summary_accepts_all_zero_counts() {
        let response = GovernanceSummaryResponseModel {
            object: None,
            collections: Some(Box::new(GovernanceCollectionCountsModel {
                total: Some(0),
                gated: Some(0),
                ungated: Some(0),
            })),
            items: Some(Box::new(GovernanceItemCountsModel {
                total: Some(0),
                gated: Some(0),
                ungated: Some(0),
                gapped: Some(0),
            })),
            rules: Some(Box::new(GovernanceRuleCountsModel { enabled: Some(0) })),
        };

        let result = get_summary_with(response).await.unwrap();

        assert_eq!(result.rules.enabled, 0);
        assert_eq!(result.items.gapped, 0);
    }

    /// A missing section or count must fail closed rather than be reported as zero.
    #[tokio::test]
    async fn missing_sections_and_counts_are_missing_field_errors() {
        let mutations: [Mutation; 11] = [
            |r| r.collections = None,
            |r| r.items = None,
            |r| r.rules = None,
            |r| r.collections.as_mut().unwrap().total = None,
            |r| r.collections.as_mut().unwrap().gated = None,
            |r| r.collections.as_mut().unwrap().ungated = None,
            |r| r.items.as_mut().unwrap().total = None,
            |r| r.items.as_mut().unwrap().gated = None,
            |r| r.items.as_mut().unwrap().ungated = None,
            |r| r.items.as_mut().unwrap().gapped = None,
            |r| r.rules.as_mut().unwrap().enabled = None,
        ];

        for mutate in mutations {
            let mut response = sample_response();
            mutate(&mut response);

            let result = get_summary_with(response).await;

            assert!(
                matches!(result, Err(GovernanceError::MissingField(_))),
                "expected MissingField, got {result:?}"
            );
        }
    }

    /// Each negative count is rejected under its own name, so a mislabelled field would fail here.
    #[test]
    fn every_negative_count_is_rejected_and_names_its_field() {
        let mutations: [(Mutation, &str); 8] = [
            (
                |r| r.collections.as_mut().unwrap().total = Some(-1),
                "collections.total",
            ),
            (
                |r| r.collections.as_mut().unwrap().gated = Some(-1),
                "collections.gated",
            ),
            (
                |r| r.collections.as_mut().unwrap().ungated = Some(-1),
                "collections.ungated",
            ),
            (
                |r| r.items.as_mut().unwrap().total = Some(-1),
                "items.total",
            ),
            (
                |r| r.items.as_mut().unwrap().gated = Some(-1),
                "items.gated",
            ),
            (
                |r| r.items.as_mut().unwrap().ungated = Some(-1),
                "items.ungated",
            ),
            (
                |r| r.items.as_mut().unwrap().gapped = Some(i32::MIN),
                "items.gapped",
            ),
            (
                |r| r.rules.as_mut().unwrap().enabled = Some(-1),
                "rules.enabled",
            ),
        ];

        for (mutate, field) in mutations {
            let mut response = sample_response();
            mutate(&mut response);

            let result = GovernanceSummaryView::try_from(response);

            assert!(
                matches!(&result, Err(GovernanceError::NegativeCount(name)) if *name == field),
                "expected NegativeCount({field}), got {result:?}"
            );
        }
    }

    fn api_error(status: reqwest::StatusCode) -> bitwarden_api_api::ApiError {
        bitwarden_api_api::ApiError::Response(bitwarden_api_api::ResponseContent {
            status,
            message: String::new(),
        })
    }

    /// `403` and `404` are left for the caller to interpret; neither is remapped.
    #[tokio::test]
    async fn api_errors_pass_through_as_api() {
        for status in [
            reqwest::StatusCode::FORBIDDEN,
            reqwest::StatusCode::NOT_FOUND,
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let api_client = ApiClient::new_mocked(move |mock| {
                mock.governance_api
                    .expect_get_summary()
                    .returning(move |_org_id| Err(api_error(status)))
                    .once();
            });

            let result = client(api_client).get_summary(org_id()).await;

            assert!(
                matches!(
                    &result,
                    Err(GovernanceError::Api(bitwarden_core::ApiError::Response(content)))
                        if content.status == status
                ),
                "expected Api({status}), got {result:?}"
            );
        }
    }
}
