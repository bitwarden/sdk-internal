use bitwarden_api_api::models::GovernanceSummaryResponseModel;
use bitwarden_core::require;
use serde::{Deserialize, Serialize};

use super::error::GovernanceError;

/// How much of an organization's shared vault is gated by access rules.
///
/// "Gated" and "ungated" are the server's words for what the epic and design documents call
/// governed and ungoverned. A shared collection is "shared folder" in the UI.
///
/// Every count is required and non-negative: a response missing any count, or carrying a negative
/// one, fails to convert rather than being reported as zero.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[bitwarden_ffi::wasm_record]
#[serde(rename_all = "camelCase")]
pub struct GovernanceSummaryView {
    /// Counts over the organization's shared collections.
    pub collections: GovernanceCollectionCounts,
    /// Counts over the items in the organization's shared collections.
    pub items: GovernanceItemCounts,
    /// Counts over the organization's access rules.
    pub rules: GovernanceRuleCounts,
}

/// Shared collections, split by whether at least one enabled access rule governs them.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[bitwarden_ffi::wasm_record]
#[serde(rename_all = "camelCase")]
pub struct GovernanceCollectionCounts {
    /// Every shared collection in the organization. Default "My Items" collections are not
    /// counted.
    pub total: u32,
    /// Collections governed by at least one enabled access rule.
    pub gated: u32,
    /// Collections no enabled access rule governs.
    pub ungated: u32,
}

/// Items in shared collections, split by whether the collections holding them are gated.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[bitwarden_ffi::wasm_record]
#[serde(rename_all = "camelCase")]
pub struct GovernanceItemCounts {
    /// Every live (not trashed) item in at least one shared collection.
    pub total: u32,
    /// Items whose every collection is gated (governed).
    pub gated: u32,
    /// Items held in at least one ungated (ungoverned) collection. Includes every `gapped` item.
    pub ungated: u32,
    /// Items held in both a gated and an ungated collection, so reachable around the gate.
    pub gapped: u32,
}

/// The organization's access rules.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[bitwarden_ffi::wasm_record]
#[serde(rename_all = "camelCase")]
pub struct GovernanceRuleCounts {
    /// Access rules that are currently enabled.
    pub enabled: u32,
}

impl TryFrom<GovernanceSummaryResponseModel> for GovernanceSummaryView {
    type Error = GovernanceError;

    fn try_from(response: GovernanceSummaryResponseModel) -> Result<Self, Self::Error> {
        let collections = require!(response.collections);
        let items = require!(response.items);
        let rules = require!(response.rules);

        Ok(Self {
            collections: GovernanceCollectionCounts {
                total: count(require!(collections.total), "collections.total")?,
                gated: count(require!(collections.gated), "collections.gated")?,
                ungated: count(require!(collections.ungated), "collections.ungated")?,
            },
            items: GovernanceItemCounts {
                total: count(require!(items.total), "items.total")?,
                gated: count(require!(items.gated), "items.gated")?,
                ungated: count(require!(items.ungated), "items.ungated")?,
                gapped: count(require!(items.gapped), "items.gapped")?,
            },
            rules: GovernanceRuleCounts {
                enabled: count(require!(rules.enabled), "rules.enabled")?,
            },
        })
    }
}

/// Converts a wire-side count, rejecting a negative value instead of clamping it.
fn count(value: i32, field: &'static str) -> Result<u32, GovernanceError> {
    u32::try_from(value).map_err(|_| GovernanceError::NegativeCount(field))
}
