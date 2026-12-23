//! An `at_end` rule must hold in every end state: a state where no choice leads to a next state.

use bitwarden_test::model_check::{Checker, Model, Outcome, RuleKind, rules};

use crate::counter::{Counter, CounterProjection};

/// A countdown from `from` to 0. It counts down while it is above 0, so 0 is its only end state.
struct Countdown {
    from: u32,
}

impl Model for Countdown {
    type State = u32;
    type Choice = ();
    type Projection = CounterProjection;
    type ChoiceProjection = ();

    fn initial_states(&self) -> Vec<u32> {
        vec![self.from]
    }

    fn choices(&self, _count: &u32) -> Vec<()> {
        vec![()]
    }

    fn apply(&self, count: &u32, _down: &()) -> Option<u32> {
        count.checked_sub(1)
    }

    fn project(&self, count: &u32) -> CounterProjection {
        CounterProjection { count: *count }
    }

    fn project_choice(&self, _choice: &Self::Choice) {}

    fn describe(&self, _down: &()) -> String {
        "count down".to_owned()
    }
}

rules! {
    /// The rules at the end of a count.
    EndRules for CounterProjection;
    /// When nothing can happen any more, the count is 0.
    at_end ends_at_zero: |s| s.count == 0;
}

rules! {
    /// A rule at the end of a count that must fail.
    WrongEndRules for CounterProjection;
    /// When nothing can happen any more, the count is above 0.
    at_end ends_above_zero: |s| s.count > 0;
}

#[test]
fn an_at_end_rule_holds_when_every_end_state_satisfies_it() {
    let report = Checker::new(Countdown { from: 3 })
        .rules(EndRules::all_rules())
        .run();

    assert_eq!(report.end_states, 1);
    assert_eq!(
        report
            .rule(EndRules::EndsAtZero)
            .expect("the rule exists")
            .kind,
        RuleKind::AtEnd
    );
    report.assert_all_pass();
}

#[test]
fn a_failing_at_end_rule_reports_the_path_to_the_end_state() {
    let report = Checker::new(Countdown { from: 3 })
        .rules(WrongEndRules::all_rules().with_failing_exception(WrongEndRules::EndsAboveZero))
        .run();

    let Outcome::Fails(shortest) = &report
        .rule(WrongEndRules::EndsAboveZero)
        .expect("the rule exists")
        .outcome
    else {
        panic!("ends_above_zero should fail:\n{report}");
    };
    assert_eq!(
        shortest.path.to_string(),
        "1. count down\n2. count down\n3. count down\n"
    );
    report.assert_all_pass();
}

#[test]
fn an_end_state_at_the_depth_limit_counts() {
    let report = Checker::new(Countdown { from: 3 })
        .rules(WrongEndRules::all_rules().with_failing_exception(WrongEndRules::EndsAboveZero))
        .max_depth(3)
        .run();

    assert!(report.is_complete(), "{report}");
    assert_eq!(report.end_states, 1);
    report.assert_all_pass();
}

#[test]
fn a_state_beyond_a_limit_is_not_an_end_state() {
    let report = Checker::new(Countdown { from: 3 })
        .rules(EndRules::all_rules())
        .max_depth(2)
        .run();

    assert!(!report.is_complete());
    assert_eq!(report.end_states, 0);
    let result = report.rule(EndRules::EndsAtZero).expect("the rule exists");
    assert_eq!(result.outcome, Outcome::NoEndState);
    assert!(
        report
            .to_string()
            .contains("ends_at_zero  no end state within limits"),
        "{report}"
    );
    // A limit can stop the search before it reaches an end state, so the bounded check passes.
    report.assert_all_pass_within_limits();
}

#[test]
#[should_panic(expected = "The search stopped at the depth limit of 2 steps")]
fn an_at_end_rule_with_no_end_state_within_limits_fails_the_full_assertion() {
    Checker::new(Countdown { from: 3 })
        .rules(EndRules::all_rules())
        .max_depth(2)
        .run()
        .assert_all_pass();
}

#[test]
#[should_panic(expected = "`ends_at_zero` checks nothing: the search found no end state.")]
fn an_at_end_rule_fails_the_assertion_when_a_complete_search_finds_no_end_state() {
    // The counter can always count up or reset, so it has no end state.
    let report = Checker::new(Counter { bound: 2 })
        .rules(EndRules::all_rules())
        .run();

    assert!(
        report
            .to_string()
            .contains("ends_at_zero  NO END STATE: the rule checks nothing"),
        "{report}"
    );
    report.assert_all_pass();
}

#[test]
#[should_panic(expected = "Expected `ends_above_zero` to fail, but the search found no end state.")]
fn a_failing_exception_needs_an_end_state() {
    Checker::new(Counter { bound: 2 })
        .rules(WrongEndRules::all_rules().with_failing_exception(WrongEndRules::EndsAboveZero))
        .run()
        .assert_all_pass();
}

#[test]
#[should_panic(
    expected = "`with_unreachable_exception` needs a `sometimes` rule, and \
                           `ends_at_zero` is an `at_end` rule"
)]
fn an_unreachable_exception_on_an_at_end_rule_panics() {
    let _rules = EndRules::all_rules::<()>().with_unreachable_exception(EndRules::EndsAtZero);
}
