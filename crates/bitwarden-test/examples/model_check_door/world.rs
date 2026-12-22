//! The world that the checker explores: the door alone. Every action can happen in every state.

use bitwarden_test::model_check::{Model, World};

use crate::{production::Door, spec::DoorProjection};

/// A closed door, and a person who tries every action.
pub fn door() -> impl Model<Projection = DoorProjection> {
    World::single(Door::Closed, Door::step).project_with(|world| projection_of(world.only()))
}

/// What an observer sees of the door.
fn projection_of(door: &Door) -> DoorProjection {
    match door {
        Door::Closed => DoorProjection::Closed,
        Door::Open => DoorProjection::Open,
        Door::Locked => DoorProjection::Locked,
    }
}
