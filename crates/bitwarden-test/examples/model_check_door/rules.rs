//! The rules of the door.
//!
//! The world uses the state of the door as its projection, so these rules read `Door` directly.

use bitwarden_test::model_check::rules;

use crate::production::Door;

rules! {
    /// The rules of the door.
    ///
    /// The rules contain no `always` rule. `Door` has no value for a door that is open and
    /// locked, so no rule must check for that state.
    pub DoorRules for Door;
    /// Someone can lock the door.
    sometimes door_locked: |s| *s == Door::Locked;
}
