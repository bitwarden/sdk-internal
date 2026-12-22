//! The spec of the door: the rules.
//!
//! The world uses the state of the door as the projection, so the rules read `Door` directly. The
//! spec does not use the world.

use bitwarden_test::model_check::{Rule, rules};

use crate::production::Door;

/// The rules of the door.
///
/// The rules contain no `always` rule. `Door` has no value for a door that is open and locked, so
/// no rule must check for that state.
pub fn door_rules() -> Vec<Rule<Door>> {
    rules! { for Door;
        /// Someone can lock the door.
        sometimes door_locked: |s| *s == Door::Locked;
    }
}
