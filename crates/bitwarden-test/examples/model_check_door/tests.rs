//! The tests of the door. `main` calls the same functions.

use bitwarden_test::model_check::{Checker, Paths, replay_all};

use crate::{
    harness::{DoorModel, RealDoor},
    production::Door,
    spec::door_rules,
};

/// Finds every reachable state of the door model and checks the rules in each one. The assertion
/// prints the report.
pub fn check_door() {
    Checker::new(DoorModel)
        .rules(door_rules())
        .run()
        .assert()
        .reaches(["door_locked"])
        .others_hold();
}

/// Makes the real door follow every path of the model of up to 6 steps.
pub async fn replay_door() {
    let model = DoorModel;
    replay_all(
        &model,
        Paths::up_to_depth(&model, 6),
        async |initial: &Door| RealDoor {
            door: initial.clone(),
        },
    )
    .await
    .expect("the real door follows the model");
}

#[test]
fn door_rules_hold() {
    check_door();
}

#[tokio::test(start_paused = true)]
async fn the_real_door_follows_the_model() {
    replay_door().await;
}
