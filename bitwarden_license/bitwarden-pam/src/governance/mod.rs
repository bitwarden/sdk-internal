//! PAM governance reads behind the Coverage page.
//!
//! Organization-wide, ids-only reads: the client names items and shared folders from its own state.

mod client;
mod error;
mod models;

pub use client::GovernanceClient;
pub use error::GovernanceError;
pub use models::GatingGapView;
