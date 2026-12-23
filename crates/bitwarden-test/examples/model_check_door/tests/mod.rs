//! The check of the door: the tests, and the functions that `main` calls.

pub mod replay;
pub mod rules;
pub mod world;

use bitwarden_test::model_check::{Checker, Replayer, World};

use self::{replay::real_door, rules::DoorRules, world::door};
use crate::door::{Code, Door, DoorInput, MAX_FAILED_ATTEMPTS};

/// Finds every reachable state of the door and checks that every rule passes. The assertion
/// prints the report.
pub fn check_door() {
    Checker::new(door())
        .rules(DoorRules::all_rules())
        .run()
        .assert_all_pass();
}

/// The step function of a door with an off-by-one bug. It copies the keypad arms of
/// `Door::handle`, but checks the count with `>` where `Door::handle` checks it with `>=`. So a
/// door with `MAX_FAILED_ATTEMPTS` failed attempts takes one more code.
fn handle_with_off_by_one(door: &Door, input: &DoorInput) -> Door {
    match (door, input) {
        (Door::Locked { failed_attempts }, DoorInput::Unlock(_))
            if *failed_attempts > MAX_FAILED_ATTEMPTS =>
        {
            door.clone()
        }
        (Door::Locked { .. }, DoorInput::Unlock(Code::Right)) => Door::Closed,
        (Door::Locked { failed_attempts }, DoorInput::Unlock(Code::Wrong)) => Door::Locked {
            failed_attempts: failed_attempts + 1,
        },
        _ => door.handle(input),
    }
}

/// Checks a door with the off-by-one bug of [`handle_with_off_by_one`]. The checker finds the bug:
/// `failed_attempts_stay_in_range` fails, and the failing exception says that it must. This also
/// shows that the rule can fail at all: a rule that never fails, even on code with a bug, proves
/// nothing. The assertion prints the report.
pub fn check_door_with_off_by_one() {
    let world = World::single(Door::Closed, handle_with_off_by_one).state_as_projection();
    Checker::new(world)
        .rules(DoorRules::all_rules().with_failing_exception(DoorRules::FailedAttemptsStayInRange))
        .run()
        .assert_all_pass();
}

/// Replays every path of up to 6 steps against the motor door. After each step, the state of the
/// motor door must be the state of the door in the world. The assertion prints the first path
/// where they disagree, and the difference.
///
/// Every input can arrive in every state, so the door has 5 to the power of the depth paths. Six
/// steps are enough to block the keypad and enter one more code.
pub async fn replay_door() {
    Replayer::new(door(), real_door())
        .max_depth(6)
        .run()
        .await
        .assert_all_match();
}

#[test]
fn door_rules_pass() {
    check_door();
}

#[test]
fn failed_attempts_stay_in_range_fails_for_an_off_by_one_bug() {
    check_door_with_off_by_one();
}

/// A door whose keypad ignores the right code never unlocks. The unreachable exception says that
/// `right_code_unlocks_door` must not be reached for this door. So the rule can tell a door that
/// unlocks from a door that does not.
#[test]
fn right_code_unlocks_door_is_not_reached_for_a_door_that_never_unlocks() {
    fn handle_without_unlock(door: &Door, input: &DoorInput) -> Door {
        match (door, input) {
            (Door::Locked { .. }, DoorInput::Unlock(Code::Right)) => door.clone(),
            _ => door.handle(input),
        }
    }

    let world = World::single(Door::Closed, handle_without_unlock).state_as_projection();
    Checker::new(world)
        .rules(DoorRules::all_rules().with_unreachable_exception(DoorRules::RightCodeUnlocksDoor))
        .run()
        .assert_all_pass();
}

/// A door whose keypad accepts any code unlocks with a wrong code. The failing exception says
/// that `wrong_code_unlocks_door` must fail for this door. So the rule can tell the right code
/// from a wrong one. A wrong code never counts as a failed attempt on this door, so the door never
/// reaches the maximum, and `maximum_failed_attempts_reached` has an unreachable exception.
#[test]
fn wrong_code_unlocks_door_fails_for_a_door_that_accepts_any_code() {
    fn handle_with_any_code(door: &Door, input: &DoorInput) -> Door {
        match (door, input) {
            (Door::Locked { .. }, DoorInput::Unlock(_)) => Door::Closed,
            _ => door.handle(input),
        }
    }

    let world = World::single(Door::Closed, handle_with_any_code).state_as_projection();
    Checker::new(world)
        .rules(
            DoorRules::all_rules()
                .with_failing_exception(DoorRules::WrongCodeUnlocksDoor)
                .with_unreachable_exception(DoorRules::MaximumFailedAttemptsReached),
        )
        .run()
        .assert_all_pass();
}

/// The paused clock skips the second that each move of the motor takes.
#[tokio::test(start_paused = true)]
async fn the_motor_door_follows_the_world() {
    replay_door().await;
}
