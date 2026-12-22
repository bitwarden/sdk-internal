//! The test setup of the door: the model that the checker explores, and the real door that replay
//! drives.
//!
//! The model contains only the environment: a person who tries every action. For the logic of the
//! door, the model calls the step function in `production.rs`.

use std::time::Duration;

use bitwarden_test::model_check::{Finite, Model, RealSystem};

use crate::{
    production::{Door, DoorAction},
    spec::DoorSnapshot,
};

/// The model of the door and a person who tries every action.
pub struct DoorModel;

impl Model for DoorModel {
    type State = Door;
    type Choice = DoorAction;
    type Snapshot = DoorSnapshot;

    fn initial_states(&self) -> Vec<Door> {
        vec![Door::Closed]
    }

    fn choices(&self, _door: &Door, choices: &mut Vec<DoorAction>) {
        choices.extend(DoorAction::all());
    }

    fn apply(&self, door: &Door, action: &DoorAction) -> Option<Door> {
        door.step(action)
    }

    fn snapshot(&self, door: &Door) -> DoorSnapshot {
        snapshot_of(door)
    }
}

/// The snapshot of a door. The model and the real door both read the door with this function.
fn snapshot_of(door: &Door) -> DoorSnapshot {
    match door {
        Door::Closed => DoorSnapshot::Closed,
        Door::Open => DoorSnapshot::Open,
        Door::Locked => DoorSnapshot::Locked,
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

    async fn snapshot(&mut self) -> DoorSnapshot {
        snapshot_of(&self.door)
    }
}
