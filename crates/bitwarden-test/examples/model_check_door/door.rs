//! The door: a plain state machine with one step function, `Door::handle`.
//!
//! In a real crate, this file is production code. It uses the harness only for the `Finite`
//! derive on `DoorInput` and `Code`.

use bitwarden_test::model_check::Finite;

/// The number of wrong codes after which the keypad blocks. A locked door with this many failed
/// attempts ignores every code, also the right one.
pub const MAX_FAILED_ATTEMPTS: u8 = 3;

/// A door with a lock and a keypad. The door is in exactly one of three states. No value of this
/// type is a door that is open and locked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum Door {
    #[default]
    Closed,
    Open,
    /// The door is locked. `failed_attempts` counts the wrong codes since the door locked.
    Locked {
        failed_attempts: u8,
    },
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
    /// Enters a code on the keypad.
    Unlock(Code),
}

/// A code that a person enters on the keypad.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Finite)]
pub enum Code {
    Right,
    Wrong,
}

impl Door {
    /// The step function of the door. Returns the next state. The door ignores an input that it
    /// does not act on in this state, for example `Open` on a locked door: the state stays the
    /// same.
    pub fn handle(&self, input: &DoorInput) -> Door {
        match (self, input) {
            (Door::Closed, DoorInput::Open) => Door::Open,
            (Door::Open, DoorInput::Close) => Door::Closed,
            (Door::Closed, DoorInput::Lock) => Door::Locked { failed_attempts: 0 },
            (Door::Locked { failed_attempts }, DoorInput::Unlock(_))
                if *failed_attempts >= MAX_FAILED_ATTEMPTS =>
            {
                self.clone()
            }
            (Door::Locked { .. }, DoorInput::Unlock(Code::Right)) => Door::Closed,
            (Door::Locked { failed_attempts }, DoorInput::Unlock(Code::Wrong)) => Door::Locked {
                failed_attempts: failed_attempts + 1,
            },
            _ => self.clone(),
        }
    }
}
