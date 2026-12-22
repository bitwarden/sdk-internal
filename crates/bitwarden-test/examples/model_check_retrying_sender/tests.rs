//! The tests of the endpoints. `main` calls the same functions.

use bitwarden_test::model_check::{Checker, Model, Outcome, Report};

use crate::{
    spec::app_rules,
    world::{two_dedup_endpoints, two_endpoints},
};

/// Finds every reachable state of the world and checks the rules in each one. The assertion names
/// the rule that must fail, and prints the report.
pub fn check_endpoints() -> Report<impl Model> {
    let report = Checker::new(two_endpoints()).rules(app_rules()).run();
    report
        .assert()
        .fails(["no_message_delivered_twice"])
        .reaches(["message_delivered"])
        .others_hold();
    report
}

/// Checks the endpoints that give each message to the app only once. Every rule holds.
pub fn check_dedup_endpoints() {
    Checker::new(two_dedup_endpoints())
        .rules(app_rules())
        .run()
        .assert()
        .reaches(["message_delivered"])
        .others_hold();
}

/// Reads the report as data: the result of a failing rule contains its shortest path.
pub fn shortest_double_delivery(report: &Report<impl Model>) -> String {
    let result = report
        .rule("no_message_delivered_twice")
        .expect("the rule exists");
    let Outcome::Fails(example) = &result.outcome else {
        panic!("no_message_delivered_twice does not fail:\n{report}");
    };
    example.path.to_string()
}

#[test]
fn a_resent_message_reaches_the_app_twice() {
    check_endpoints();
}

/// The timer of `a` fires while the acknowledgement of `b` is still in flight. A lost
/// acknowledgement gives a double delivery too, but its path is one step longer.
#[test]
fn the_shortest_double_delivery_is_a_late_acknowledgement() {
    let report = check_endpoints();
    assert_eq!(
        shortest_double_delivery(&report),
        "1. the app asks a to send 1 to b\n\
         2. the network delivers Data(1) from a to b\n\
         3. the retry timer of a fires\n\
         4. the network delivers Data(1) from a to b\n"
    );
}

#[test]
fn a_dedup_endpoint_gives_each_message_to_the_app_once() {
    check_dedup_endpoints();
}
