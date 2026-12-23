//! The real system behind the world in `world.rs`, for replay.
//!
//! The world has the door and a person who tries every input. In the real system, the door is the
//! motor door of `motor_door.rs`, and the person calls its methods.

use bitwarden_test::model_check::{Model, RealWorld, System};

use crate::{
    door::{Door, DoorInput},
    motor_door::MotorDoor,
};

/// A new motor door for each path. Each input of the path is a call to the motor door, and the
/// projection is the state of the motor door. It replays any world whose projection is `Door`.
pub fn real_door<Checked: Model<Projection = Door>>() -> impl System<Checked> {
    RealWorld::new(async || MotorDoor::default())
        .handle_input(async |door, input: &DoorInput| match input {
            DoorInput::Open => door.open().await,
            DoorInput::Close => door.close().await,
            DoorInput::Lock => door.lock().await,
            DoorInput::Unlock(code) => door.unlock(*code).await,
        })
        .project_with(async |door| door.state())
}
