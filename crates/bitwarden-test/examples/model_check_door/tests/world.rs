//! The world that the checker explores: the door alone. Every input can arrive in every state.

use bitwarden_test::model_check::{Model, World};

use crate::door::Door;

/// A closed door, and a person who tries every input. The rules read the state of the door.
pub fn door() -> impl Model<Projection = Door> {
    World::single(Door::Closed, Door::handle).state_as_projection()
}
