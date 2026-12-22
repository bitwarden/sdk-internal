//! The test setup of the door: the model that the checker explores, and the real door that replay
//! drives.
//!
//! The model contains only the environment: a person who tries every action. For the logic of the
//! door, the model calls the step function in `production.rs`.

use std::time::Duration;

use bitwarden_test::model_check::{Finite, Model, RealSystem};

use crate::{
    production::{Door, DoorAction},
    spec::DoorProjection,
};

/// The model of the door and a person who tries every action.
pub struct DoorModel;

impl Model for DoorModel {
    type State = Door;
    type Choice = DoorAction;
    type Projection = DoorProjection;

    fn initial_states(&self) -> Vec<Door> {
        vec![Door::Closed]
    }

    fn choices(&self, _door: &Door) -> Vec<DoorAction> {
        DoorAction::all()
    }

    fn apply(&self, door: &Door, action: &DoorAction) -> Option<Door> {
        door.step(action)
    }

    fn project(&self, door: &Door) -> DoorProjection {
        projection_of(door)
    }
}

/// The projection of a door. The model and the real door both read the door with this function.
fn projection_of(door: &Door) -> DoorProjection {
    match door {
        Door::Closed => DoorProjection::Closed,
        Door::Open => DoorProjection::Open,
        Door::Locked => DoorProjection::Locked,
    }
}

/// The real door for replay. It has a motor that takes a second to move.
pub struct RealDoor {
    pub door: Door,
}

impl RealSystem<DoorModel> for RealDoor {
    async fn apply(&mut self, action: &DoorAction) {
        tokio::time::sleep(Duration::from_secs(1)).await;
        self.door = self
            .door
            .step(action)
            .expect("replay only takes possible actions");
    }

    async fn project(&mut self) -> DoorProjection {
        projection_of(&self.door)
    }
}
