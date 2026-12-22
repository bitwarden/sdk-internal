//! The real counterpart of the world in `world.rs`, for replay.
//!
//! The world has the door and a person who tries every action. In the real world, the door is the
//! motor door of `motor_door.rs`, and the person calls its methods.

use bitwarden_test::model_check::{Model, RealWorld, Replay};

use crate::{
    door::{Door, DoorAction},
    motor_door::MotorDoor,
};

/// A new motor door for each path. Each action of the path is a call to the motor door, and the
/// projection is the state of the motor door. It replays any world whose projection is `Door`.
pub fn real_door<World: Model<Projection = Door>>() -> impl Replay<World> {
    RealWorld::new(async || MotorDoor::default())
        .handle_event(async |door, action: &DoorAction| match action {
            DoorAction::Open => door.open().await,
            DoorAction::Close => door.close().await,
            DoorAction::Lock => door.lock().await,
            DoorAction::Unlock => door.unlock().await,
        })
        .project_with(async |door| door.state())
}
