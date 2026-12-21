//! The tests of the channel. `main` calls the same functions.

use bitwarden_test::model_check::{Checker, Outcome, Report};

use crate::{harness::LossyChannel, spec::channel_rules};

/// Finds every reachable state of the channel model and checks the rules in each one. The
/// assertion names the rule that must fail. Every other `always` rule must hold. The assertion
/// prints the report.
pub fn check_channel() -> Report<LossyChannel> {
    let report = Checker::new(LossyChannel { messages: 2 })
        .rules(channel_rules())
        .run();
    report
        .assert()
        .fails(["no_lost_message"])
        .reaches(["all_delivered"])
        .others_hold();
    report
}

/// Reads the report as data: the result of a failing rule contains its shortest path.
pub fn shortest_lost_message(report: &Report<LossyChannel>) -> String {
    let result = report.rule("no_lost_message").expect("the rule exists");
    let Outcome::Fails(example) = &result.outcome else {
        panic!("no_lost_message does not fail:\n{report}");
    };
    example.path.to_string()
}

#[test]
fn a_dropped_frame_loses_a_message_but_keeps_the_order() {
    check_channel();
}

#[test]
fn the_shortest_path_to_a_lost_message_is_send_then_drop() {
    let report = check_channel();
    assert_eq!(
        shortest_lost_message(&report),
        "1. the sender sends the next message\n2. the channel drops its first frame\n"
    );
}
