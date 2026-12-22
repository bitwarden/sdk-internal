//! The door: a plain state machine with one step function, `Door::handle`.
//!
//! In a real crate, this file is production code. It uses the harness only for the `Finite`
//! derive on `DoorInput`.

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

/// What a person can do to the door: an input of the door.
///
/// The world tries every value of this type, so the type derives `Finite`. In a real crate, write
/// `#[cfg_attr(test, derive(Finite))]`: then only test builds use the harness. This example uses a
/// plain derive because `main` also runs the checker, and `cargo run` does not build with
/// `cfg(test)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
pub enum DoorInput {
    Open,
    Close,
    Lock,
    Unlock,
}

impl Door {
    /// The step function of the door. Returns the next state, or `None` when the door cannot take
    /// `input` in this state.
    pub fn handle(&self, input: &DoorInput) -> Option<Door> {
        match (self, input) {
            (Door::Closed, DoorInput::Open) => Some(Door::Open),
            (Door::Open, DoorInput::Close) => Some(Door::Closed),
            (Door::Closed, DoorInput::Lock) => Some(Door::Locked),
            (Door::Locked, DoorInput::Unlock) => Some(Door::Closed),
            _ => None,
        }
    }
}
