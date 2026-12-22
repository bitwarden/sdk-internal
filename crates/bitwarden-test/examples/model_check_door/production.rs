//! The door: a plain state machine with one step function.
//!
//! In a real crate, this file is production code. It uses the harness only for the `Finite`
//! derive on `DoorAction`.

use bitwarden_test::model_check::Finite;

/// A door with a lock. The door is in exactly one of three states. No value of this type is a
/// door that is open and locked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum Door {
    #[default]
    Closed,
    Open,
    Locked,
}

/// An action that a person can take on the door.
///
/// The world tries every value of this type, so the type derives `Finite`. In a real crate, write
/// `#[cfg_attr(test, derive(Finite))]`: then only test builds use the harness. This example uses a
/// plain derive because `main` also runs the checker, and `cargo run` does not build with
/// `cfg(test)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
pub enum DoorAction {
    Open,
    Close,
    Lock,
    Unlock,
}

impl Door {
    /// The step function of the door. Returns the next state, or `None` when the action is not
    /// possible in this state.
    pub fn step(&self, action: &DoorAction) -> Option<Door> {
        match (self, action) {
            (Door::Closed, DoorAction::Open) => Some(Door::Open),
            (Door::Open, DoorAction::Close) => Some(Door::Closed),
            (Door::Closed, DoorAction::Lock) => Some(Door::Locked),
            (Door::Locked, DoorAction::Unlock) => Some(Door::Closed),
            _ => None,
        }
    }
}
