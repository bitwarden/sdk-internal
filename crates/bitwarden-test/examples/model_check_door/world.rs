//! The world that the checker explores: the door alone. Every action can happen in every state.

use bitwarden_test::model_check::{Model, World};

use crate::production::Door;

/// A closed door, and a person who tries every action. The rules read the state of the door.
pub fn door() -> impl Model<Projection = Door> {
    World::single(Door::Closed, Door::step).state_as_projection()
}
