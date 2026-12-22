//! The spec of the door: the snapshot that the rules read, and the rules.
//!
//! The spec uses only the rule types of the harness. It does not use the world or the door.

use bitwarden_test::model_check::{Rule, rules};

/// What an observer sees of the door.
#[derive(Debug, PartialEq)]
pub enum DoorSnapshot {
    Closed,
    Open,
    Locked,
}

/// The rules of the door.
///
/// The rules contain no `always` rule. The snapshot has no value for a door that is open and
/// locked, so no rule must check for that state.
pub fn door_rules() -> Vec<Rule<DoorSnapshot>> {
    rules! { for DoorSnapshot;
        /// Someone can lock the door.
        sometimes door_locked: |s| *s == DoorSnapshot::Locked;
    }
}
