//! The rules of the door.
//!
//! The world uses the state of the door as its projection, so these rules read `Door` directly.
//! A state rule reads the door in one state. A step rule reads the door before and after one
//! step.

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
    /// `failed_attempts_stay_in_range` and `failed_attempts_never_go_down` could hold only because
    /// no one enters enough wrong codes.
    sometimes maximum_failed_attempts_reached: |s| {
        *s == Door::Locked { failed_attempts: MAX_FAILED_ATTEMPTS }
    };
    /// While the door stays locked, its count of failed attempts never goes down. Only an unlock
    /// with the right code starts the count again.
    always step failed_attempts_never_go_down: |before, after| match (before, after) {
        (Door::Locked { failed_attempts: before }, Door::Locked { failed_attempts: after }) => {
            after >= before
        }
        _ => true,
    };
    /// The right code can unlock a locked door. Without this, `failed_attempts_stay_in_range`
    /// could hold for a keypad that never unlocks the door. It must be a step rule: a closed door
    /// at the start and a closed door after an unlock are the same state, so a state rule cannot
    /// tell them apart.
    sometimes step right_code_unlocks_door: |before, after| {
        matches!((before, after), (Door::Locked { .. }, Door::Closed))
    };
}
