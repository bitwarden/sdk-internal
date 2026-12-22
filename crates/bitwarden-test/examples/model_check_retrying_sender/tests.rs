//! The tests of the peers. `main` calls the same functions.

use bitwarden_test::model_check::{Checker, Model, Outcome, Report};

use crate::{
    rules::AppRules,
    world::{two_deduplicating_peers, two_peers},
};

/// Finds every reachable state of the world and checks the rules in each one. The assertion
/// prints the report.
pub fn check_peers() -> Report<impl Model> {
    let report = Checker::new(two_peers())
        // This version of the peer has a known bug: it does not check for duplicates. When an
        // acknowledgement is late or lost, the sender sends the message again, and the receiver
        // gives the copy to the app a second time. The failing exception says that the checker
        // must find this bug. It also shows that `no_message_delivered_twice` can fail at all: a
        // rule that never fails, even on code with a bug, proves nothing.
        // `check_deduplicating_peers` checks the version that fixes the bug, and every rule passes.
        .rules(AppRules::all_rules().with_failing_exception(AppRules::NoMessageDeliveredTwice))
        .run();
    report.assert_all_pass();
    report
}

/// Checks the peers that give each message to the app only once. Every rule passes.
pub fn check_deduplicating_peers() {
    Checker::new(two_deduplicating_peers())
        .rules(AppRules::all_rules())
        .run()
        .assert_all_pass();
}

/// Reads the report as data: the result of a failing rule contains its shortest path.
pub fn shortest_double_delivery(report: &Report<impl Model>) -> String {
    let result = report
        .rule(AppRules::NoMessageDeliveredTwice)
        .expect("the rule exists");
    let Outcome::Fails(example) = &result.outcome else {
        panic!("no_message_delivered_twice does not fail:\n{report}");
    };
    example.path.to_string()
}

#[test]
fn a_resent_message_reaches_the_app_twice() {
    check_peers();
}

/// The timer of `a` fires while the acknowledgement of `b` is still in flight. A lost
/// acknowledgement gives a double delivery too, but its path is one step longer.
#[test]
fn the_shortest_double_delivery_is_a_late_acknowledgement() {
    let report = check_peers();
    assert_eq!(
        shortest_double_delivery(&report),
        "1. the app asks a to send 1 to b\n\
         2. the network delivers Data(1) from a to b\n\
         3. the retry timer of a fires\n\
         4. the network delivers Data(1) from a to b\n"
    );
}

#[test]
fn a_deduplicating_peer_gives_each_message_to_the_app_once() {
    check_deduplicating_peers();
}
