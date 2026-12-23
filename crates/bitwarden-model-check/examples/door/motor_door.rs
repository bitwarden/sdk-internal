//! The motor door: the real door. A motor moves the door and the bolt, and each move takes a
//! second. The motor door runs the step function of `door.rs`, so the logic of the door is
//! in one place.
//!
//! In a real crate, this file is production code, like `door.rs`.

use std::time::Duration;

use crate::door::{Code, Door, DoorInput};

/// The time that the motor takes for one move.
pub const MOVE_TIME: Duration = Duration::from_secs(1);

/// A door with a motor.
#[derive(Default)]
pub struct MotorDoor {
    door: Door,
}

impl MotorDoor {
    /// Opens the door. A door that is open or locked stays as it is.
    pub async fn open(&mut self) {
        self.move_to(DoorInput::Open).await;
    }

    /// Closes the door. A door that is closed or locked stays as it is.
    pub async fn close(&mut self) {
        self.move_to(DoorInput::Close).await;
    }

    /// Locks the door. Only a closed door locks.
    pub async fn lock(&mut self) {
        self.move_to(DoorInput::Lock).await;
    }

    /// Enters `code` on the keypad. The right code unlocks a locked door, and a wrong code counts
    /// as a failed attempt. After [`MAX_FAILED_ATTEMPTS`] failed attempts, the keypad ignores every
    /// code.
    ///
    /// [`MAX_FAILED_ATTEMPTS`]: crate::door::MAX_FAILED_ATTEMPTS
    pub async fn unlock(&mut self, code: Code) {
        self.move_to(DoorInput::Unlock(code)).await;
    }

    /// The state of the door.
    pub fn state(&self) -> Door {
        self.door.clone()
    }

    /// Runs the motor when `input` changes the state of the door.
    async fn move_to(&mut self, input: DoorInput) {
        let next = self.door.handle(&input);
        if next != self.door {
            tokio::time::sleep(MOVE_TIME).await;
            self.door = next;
        }
    }
}
