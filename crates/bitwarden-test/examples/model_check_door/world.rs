//! The world that the checker explores: the door alone. Every action can happen in every state.

use bitwarden_test::model_check::{Model, World};

use crate::{production::Door, spec::DoorSnapshot};

/// A closed door, and a person who tries every action.
pub fn door() -> impl Model<Snapshot = DoorSnapshot> {
    World::single(Door::Closed, Door::step).snapshot_with(|world| snapshot_of(world.only()))
}

/// What an observer sees of the door.
fn snapshot_of(door: &Door) -> DoorSnapshot {
    match door {
        Door::Closed => DoorSnapshot::Closed,
        Door::Open => DoorSnapshot::Open,
        Door::Locked => DoorSnapshot::Locked,
    }
}
