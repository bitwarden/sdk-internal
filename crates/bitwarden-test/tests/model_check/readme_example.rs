use std::time::Duration;

use bitwarden_test::model_check::{
    Checker, Finite, Model, Paths, RealSystem, Rule, replay_all, rules,
};

// The component: a door with a lock, written as a plain state machine.

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Door {
    open: bool,
    locked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
pub enum DoorAction {
    Open,
    Close,
    Lock,
    Unlock,
}

impl Door {
    /// The step function of the door. `None` means that the action is not possible in this state.
    pub fn step(&self, action: &DoorAction) -> Option<Door> {
        let (open, locked) = match action {
            DoorAction::Open if !self.open && !self.locked => (true, false),
            DoorAction::Close if self.open => (false, false),
            DoorAction::Lock if !self.open && !self.locked => (false, true),
            DoorAction::Unlock if self.locked => (false, false),
            _ => return None,
        };
        Some(Door { open, locked })
    }
}

// The model: the real step function, and an environment that tries every action.

struct DoorModel;

#[derive(Debug, PartialEq)]
struct DoorSnapshot {
    open: bool,
    locked: bool,
}

impl Model for DoorModel {
    type State = Door;
    type Choice = DoorAction;
    type Snapshot = DoorSnapshot;

    fn initial_states(&self) -> Vec<Door> {
        vec![Door {
            open: false,
            locked: false,
        }]
    }

    fn choices(&self, _door: &Door, choices: &mut Vec<DoorAction>) {
        choices.extend(DoorAction::all());
    }

    fn apply(&self, door: &Door, action: &DoorAction) -> Option<Door> {
        door.step(action)
    }

    fn snapshot(&self, door: &Door) -> DoorSnapshot {
        DoorSnapshot {
            open: door.open,
            locked: door.locked,
        }
    }
}

// The rules: what must always hold, and what must be reachable.

fn door_rules() -> Vec<Rule<DoorSnapshot>> {
    rules! { for DoorSnapshot;
        /// A locked door is closed.
        always locked_door_is_closed: |s| !(s.locked && s.open);
        /// Someone can lock the door.
        sometimes door_locked: |s| s.locked;
    }
}

#[test]
fn door_rules_hold() {
    Checker::new(DoorModel)
        .rules(door_rules())
        .run()
        .assert()
        .reaches(["door_locked"])
        .others_hold();
}

// The replay: the real system follows every path of the model.

/// The real door has a motor that takes a second to move.
struct RealDoor {
    door: Door,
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
        DoorSnapshot {
            open: self.door.open,
            locked: self.door.locked,
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_real_door_follows_the_model() {
    let model = DoorModel;
    replay_all(
        &model,
        Paths::up_to_depth(&model, 6),
        async |initial: &Door| RealDoor {
            door: initial.clone(),
        },
    )
    .await
    .unwrap();
}
