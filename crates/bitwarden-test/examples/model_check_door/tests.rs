//! The tests of the door. `main` calls the same function.

use bitwarden_test::model_check::Checker;

use crate::{rules::DoorRules, world::door};

/// Finds every reachable state of the door and checks that every rule passes. The assertion
/// prints the report.
pub fn check_door() {
    Checker::new(door())
        .rules(DoorRules::all_rules())
        .run()
        .assert_all_pass();
}

#[test]
fn door_rules_pass() {
    check_door();
}
