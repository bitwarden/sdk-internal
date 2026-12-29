use bitwarden_api_api::models::GovernanceGatingGapResponseModel;
use bitwarden_collections::collection::CollectionId;
use bitwarden_core::require;
use bitwarden_vault::CipherId;
use serde::{Deserialize, Serialize};

use crate::{AccessRuleId, error::PamDecodeError};

/// An item an enabled access rule governs through one collection that stays reachable, ungoverned,
/// through another. Ids only, never names.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[bitwarden_ffi::wasm_record]
#[serde(rename_all = "camelCase")]
pub struct GatingGapView {
    /// The item.
    pub cipher_id: CipherId,
    /// The item's collections that an enabled rule governs.
    pub gated_collection_ids: Vec<CollectionId>,
    /// The item's collections that no enabled rule governs: the routes around the rule.
    pub ungated_collection_ids: Vec<CollectionId>,
    /// The enabled rules governing [`gated_collection_ids`](Self::gated_collection_ids).
    pub gating_rule_ids: Vec<AccessRuleId>,
}

impl TryFrom<GovernanceGatingGapResponseModel> for GatingGapView {
    type Error = PamDecodeError;

    fn try_from(response: GovernanceGatingGapResponseModel) -> Result<Self, Self::Error> {
        Ok(Self {
            cipher_id: CipherId::new(require!(response.cipher_id)),
            gated_collection_ids: response
                .gated_collection_ids
                .unwrap_or_default()
                .into_iter()
                .map(CollectionId::new)
                .collect(),
            ungated_collection_ids: response
                .ungated_collection_ids
                .unwrap_or_default()
                .into_iter()
                .map(CollectionId::new)
                .collect(),
            gating_rule_ids: response
                .gating_rule_ids
                .unwrap_or_default()
                .into_iter()
                .map(AccessRuleId::new)
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use uuid::uuid;

    use super::*;

    #[test]
    fn converts_a_full_gap() {
        let mut response = GovernanceGatingGapResponseModel::new();
        response.cipher_id = Some(uuid!("11111111-1111-1111-1111-111111111111"));
        response.gated_collection_ids = Some(vec![uuid!("22222222-2222-2222-2222-222222222222")]);
        response.ungated_collection_ids = Some(vec![
            uuid!("33333333-3333-3333-3333-333333333333"),
            uuid!("44444444-4444-4444-4444-444444444444"),
        ]);
        response.gating_rule_ids = Some(vec![uuid!("55555555-5555-5555-5555-555555555555")]);

        let view = GatingGapView::try_from(response).unwrap();

        assert_eq!(
            view,
            GatingGapView {
                cipher_id: CipherId::new(uuid!("11111111-1111-1111-1111-111111111111")),
                gated_collection_ids: vec![CollectionId::new(uuid!(
                    "22222222-2222-2222-2222-222222222222"
                ))],
                ungated_collection_ids: vec![
                    CollectionId::new(uuid!("33333333-3333-3333-3333-333333333333")),
                    CollectionId::new(uuid!("44444444-4444-4444-4444-444444444444")),
                ],
                gating_rule_ids: vec![AccessRuleId::new(uuid!(
                    "55555555-5555-5555-5555-555555555555"
                ))],
            }
        );
    }

    #[test]
    fn treats_omitted_lists_as_empty() {
        let mut response = GovernanceGatingGapResponseModel::new();
        response.cipher_id = Some(uuid!("11111111-1111-1111-1111-111111111111"));

        let view = GatingGapView::try_from(response).unwrap();

        assert!(view.gated_collection_ids.is_empty());
        assert!(view.ungated_collection_ids.is_empty());
        assert!(view.gating_rule_ids.is_empty());
    }

    #[test]
    fn rejects_a_gap_without_a_cipher_id() {
        let result = GatingGapView::try_from(GovernanceGatingGapResponseModel::new());

        assert!(matches!(result, Err(PamDecodeError::MissingField(_))));
    }
}
