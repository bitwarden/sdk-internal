//! PAM governance reporting.
//!
//! A read-only summary of how much of an organization's shared vault is gated by access rules.

mod client;
mod error;
mod models;

pub use client::GovernanceClient;
pub use error::GovernanceError;
pub use models::{
    GovernanceCollectionCounts, GovernanceItemCounts, GovernanceRuleCounts, GovernanceSummaryView,
};
