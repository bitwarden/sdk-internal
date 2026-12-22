//! The motor door: the real door. A motor moves the door and the bolt, and each move takes a
//! second. The motor door runs the step function of `production.rs`, so the logic of the door is
//! in one place.
//!
//! In a real crate, this file is production code, like `production.rs`.

use std::time::Duration;

use crate::production::{Door, DoorAction};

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
        self.move_to(DoorAction::Open).await;
    }

    /// Closes the door. A door that is closed or locked stays as it is.
    pub async fn close(&mut self) {
        self.move_to(DoorAction::Close).await;
    }

    /// Locks the door. Only a closed door locks.
    pub async fn lock(&mut self) {
        self.move_to(DoorAction::Lock).await;
    }

    /// Unlocks the door. Only a locked door unlocks.
    pub async fn unlock(&mut self) {
        self.move_to(DoorAction::Unlock).await;
    }

    /// The state of the door.
    pub fn state(&self) -> Door {
        self.door.clone()
    }

    /// Runs the motor when the door can take `action`.
    async fn move_to(&mut self, action: DoorAction) {
        if let Some(next) = self.door.step(&action) {
            tokio::time::sleep(MOVE_TIME).await;
            self.door = next;
        }
    }
}
