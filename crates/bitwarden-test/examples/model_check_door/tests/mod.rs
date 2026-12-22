//! The check of the door: the tests, and the functions that `main` calls.

pub mod replay;
pub mod rules;
pub mod world;

use bitwarden_test::model_check::{Checker, Replayer};

use self::{replay::real_door, rules::DoorRules, world::door};

/// Finds every reachable state of the door and checks that every rule passes. The assertion
/// prints the report.
pub fn check_door() {
    Checker::new(door())
        .rules(DoorRules::all_rules())
        .run()
        .assert_all_pass();
}

/// Replays every path of up to 12 steps against the motor door. After each step, the state of the
/// motor door must be the state of the door in the world. The assertion prints the first path
/// where they disagree, and the difference.
pub async fn replay_door() {
    Replayer::new(door(), real_door())
        .max_depth(12)
        .run()
        .await
        .assert_all_match();
}

#[test]
fn door_rules_pass() {
    check_door();
}

/// The paused clock skips the second that each move of the motor takes.
#[tokio::test(start_paused = true)]
async fn the_motor_door_follows_the_world() {
    replay_door().await;
}
