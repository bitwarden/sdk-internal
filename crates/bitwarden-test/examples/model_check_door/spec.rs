//! The spec of the door: the projection that the rules read, and the rules.
//!
//! The spec uses only the rule types of the harness. It does not use the model or the door.

use bitwarden_test::model_check::{Rule, rules};

/// What an observer sees of the door.
#[derive(Debug, PartialEq)]
pub enum DoorProjection {
    Closed,
    Open,
    Locked,
}

/// The rules of the door.
///
/// The rules contain no `always` rule. The projection has no value for a door that is open and
/// locked, so no rule must check for that state.
pub fn door_rules() -> Vec<Rule<DoorProjection>> {
    rules! { for DoorProjection;
        /// Someone can lock the door.
        sometimes door_locked: |s| *s == DoorProjection::Locked;
    }
}
