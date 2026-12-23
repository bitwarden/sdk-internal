//! The rules of the door.
//!
//! The world uses the state of the door as its projection, so these rules read `Door` directly.

use bitwarden_test::model_check::rules;

use crate::door::{Door, MAX_FAILED_ATTEMPTS};

rules! {
    /// The rules of the door.
    ///
    /// `Door` has no value for a door that is open and locked, so no rule must check for that
    /// state.
    pub DoorRules for Door;
    /// A locked door counts at most `MAX_FAILED_ATTEMPTS` failed attempts. The type allows any
    /// `u8`, so only the logic of `Door::handle` keeps the count in range.
    always failed_attempts_stay_in_range: |s| match s {
        Door::Locked { failed_attempts } => *failed_attempts <= MAX_FAILED_ATTEMPTS,
        Door::Closed | Door::Open => true,
    };
    /// The door can reach the maximum of failed attempts. Without this,
    /// `failed_attempts_stay_in_range` could hold only because no one enters enough wrong codes.
    sometimes maximum_failed_attempts_reached: |s| {
        *s == Door::Locked { failed_attempts: MAX_FAILED_ATTEMPTS }
    };
}
