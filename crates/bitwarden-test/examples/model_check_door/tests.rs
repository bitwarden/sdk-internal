//! The tests of the door. `main` calls the same function.

use bitwarden_test::model_check::Checker;

use crate::{spec::door_rules, world::door};

/// Finds every reachable state of the door and checks the rules in each one. The assertion prints
/// the report.
pub fn check_door() {
    Checker::new(door())
        .rules(door_rules())
        .run()
        .assert()
        .reaches(["door_locked"])
        .others_hold();
}

#[test]
fn door_rules_hold() {
    check_door();
}
