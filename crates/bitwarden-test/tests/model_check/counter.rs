//! A counter with an upper bound, written without the harness macros.

use bitwarden_test::model_check::{
    Checker, Expectation, LimitReached, Model, Outcome, Rule, RuleId, RuleKind, RuleSet, rules,
};

/// A counter from 0 to `bound`. It can count up when it is below the bound. It can reset to 0
/// when it is above 0.
#[derive(Clone)]
pub struct Counter {
    pub bound: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CounterChoice {
    Increment,
    Reset,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CounterProjection {
    pub count: u32,
}

impl Model for Counter {
    type State = u32;
    type Choice = CounterChoice;
    type Projection = CounterProjection;
    type ChoiceProjection = ();

    fn initial_states(&self) -> Vec<u32> {
        vec![0]
    }

    fn choices(&self, _state: &u32) -> Vec<CounterChoice> {
        vec![CounterChoice::Increment, CounterChoice::Reset]
    }

    fn apply(&self, state: &u32, choice: &CounterChoice) -> Option<u32> {
        match choice {
            CounterChoice::Increment if *state < self.bound => Some(state + 1),
            CounterChoice::Reset if *state > 0 => Some(0),
            CounterChoice::Increment | CounterChoice::Reset => None,
        }
    }

    fn project(&self, state: &u32) -> CounterProjection {
        CounterProjection { count: *state }
    }

    fn project_choice(&self, _choice: &Self::Choice) {}

    fn describe(&self, choice: &CounterChoice) -> String {
        match choice {
            CounterChoice::Increment => "count up".to_owned(),
            CounterChoice::Reset => "reset to 0".to_owned(),
        }
    }
}

/// The rules of the counter, written without `rules!`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CounterRules {
    WithinBound,
    ReachesBound,
}

impl RuleId for CounterRules {
    fn name(&self) -> &str {
        match self {
            CounterRules::WithinBound => "within_bound",
            CounterRules::ReachesBound => "reaches_bound",
        }
    }
}

pub fn counter_rules(bound: u32) -> RuleSet<CounterProjection, CounterRules> {
    RuleSet::new(vec![
        Rule::always(
            "within_bound",
            "The counter never exceeds its bound.",
            move |projection: &CounterProjection| projection.count <= bound,
        ),
        Rule::sometimes(
            "reaches_bound",
            "The counter can reach its bound. Without this, `within_bound` could hold only because \
             the counter never counts up.",
            move |projection: &CounterProjection| projection.count == bound,
        ),
    ])
}

rules! {
    /// A second rule set for the counter, to run next to `counter_rules`.
    ShowRules for CounterProjection;
    /// The counter never shows 2.
    always never_two: |s| s.count != 2;
}

#[test]
fn every_state_is_found_and_the_rules_hold() {
    let report = Checker::new(Counter { bound: 5 })
        .rules(counter_rules(5))
        .run();

    assert_eq!(report.states, 6);
    assert_eq!(report.depth, 5);
    assert!(report.is_complete());
    report.assert_all_pass();
}

#[test]
fn a_failing_rule_reports_its_shortest_path() {
    let stays_below_three = Rule::always(
        "stays_below_three",
        "The counter stays below 3.",
        |projection: &CounterProjection| projection.count < 3,
    );
    let report = Checker::new(Counter { bound: 5 })
        .rule(stays_below_three.clone())
        .run();

    let result = report.rule(&stays_below_three).expect("the rule exists");
    assert_eq!(result.kind, RuleKind::Always);
    let Outcome::Fails(shortest) = &result.outcome else {
        panic!("the rule should fail: {report}");
    };
    assert_eq!(
        shortest.path.choices().cloned().collect::<Vec<_>>(),
        vec![CounterChoice::Increment; 3]
    );
    assert_eq!(*shortest.path.end_state(), 3);
    assert_eq!(
        shortest.path.to_string(),
        "1. count up\n2. count up\n3. count up\n"
    );
}

#[test]
fn the_report_prints_results_and_failing_paths() {
    let report = Checker::new(Counter { bound: 2 })
        .rules(counter_rules(2))
        .rule(Rule::always(
            "never_two",
            "The counter never shows 2.",
            |projection: &CounterProjection| projection.count != 2,
        ))
        .run();

    let text = report.to_string();
    assert!(text.contains("3 states, depth 2"), "{text}");
    assert!(
        text.contains("The search found every reachable state."),
        "{text}"
    );
    assert!(text.contains("within_bound   holds"), "{text}");
    assert!(text.contains("reaches_bound  reached"), "{text}");
    assert!(text.contains("never_two      FAILS"), "{text}");
    assert!(
        text.contains("Decision: The counter never shows 2."),
        "{text}"
    );
    assert!(text.contains("1. count up\n      2. count up"), "{text}");
    assert!(text.contains("count: 2"), "{text}");
}

#[test]
fn a_run_takes_several_rule_sets_each_with_its_exceptions() {
    Checker::new(Counter { bound: 2 })
        .rules(counter_rules(2))
        .rules(ShowRules::all_rules().with_failing_exception(ShowRules::NeverTwo))
        .run()
        .assert_all_pass();
}

#[test]
#[should_panic(expected = "Expected `within_bound` to fail, but it holds.")]
fn the_assertion_panics_when_a_failing_exception_holds() {
    Checker::new(Counter { bound: 2 })
        .rules(counter_rules(2).with_failing_exception(CounterRules::WithinBound))
        .run()
        .assert_all_pass();
}

#[test]
#[should_panic(expected = "`never_two` fails.\n  Decision: The counter never shows 2.")]
fn the_assertion_panics_with_the_decision_of_a_failing_rule() {
    Checker::new(Counter { bound: 2 })
        .rules(ShowRules::all_rules())
        .run()
        .assert_all_pass();
}

#[test]
#[should_panic(expected = "`reaches_bound` is not reached")]
fn the_assertion_panics_when_a_sometimes_rule_is_not_reached() {
    // With a depth limit of 1, the search cannot reach the bound of 2.
    Checker::new(Counter { bound: 2 })
        .rules(counter_rules(2))
        .max_depth(1)
        .run()
        .assert_all_pass_within_limits();
}

#[test]
fn an_unreachable_exception_that_is_not_reached_passes() {
    Checker::new(Counter { bound: 2 })
        .rules(counter_rules(2).with_unreachable_exception(CounterRules::ReachesBound))
        .max_depth(1)
        .run()
        .assert_all_pass_within_limits();
}

#[test]
#[should_panic(expected = "Expected `reaches_bound` not to be reached, but it is reached.")]
fn the_assertion_panics_when_an_unreachable_exception_is_reached() {
    Checker::new(Counter { bound: 2 })
        .rules(counter_rules(2).with_unreachable_exception(CounterRules::ReachesBound))
        .run()
        .assert_all_pass();
}

#[test]
#[should_panic(
    expected = "`with_failing_exception` needs an `always`, `never`, or `at_end` rule, and \
                `reaches_bound` is a `sometimes` rule"
)]
fn a_failing_exception_on_a_sometimes_rule_panics() {
    let _rules = counter_rules(2).with_failing_exception(CounterRules::ReachesBound);
}

#[test]
#[should_panic(
    expected = "`with_unreachable_exception` needs a `sometimes` rule, and `within_bound` is an \
                `always` or `never` rule"
)]
fn an_unreachable_exception_on_an_always_rule_panics() {
    let _rules = counter_rules(2).with_unreachable_exception(CounterRules::WithinBound);
}

#[test]
fn an_exception_is_stored_with_its_rule() {
    let rules = counter_rules(2).with_failing_exception(CounterRules::WithinBound);
    assert_eq!(rules.rules()[0].expectation(), Expectation::Fail);
    assert_eq!(rules.rules()[1].expectation(), Expectation::Pass);
}

#[test]
#[should_panic(expected = "two rules are named `within_bound`")]
fn duplicate_rule_names_are_rejected() {
    Checker::new(Counter { bound: 2 })
        .rules(counter_rules(2))
        .rules(counter_rules(2))
        .run();
}

#[test]
fn a_depth_limit_that_cuts_nothing_still_counts_as_complete() {
    let report = Checker::new(Counter { bound: 5 })
        .rules(counter_rules(5))
        .max_depth(5)
        .run();
    assert_eq!(report.limit_reached, None);

    let report = Checker::new(Counter { bound: 5 })
        .rules(counter_rules(5))
        .max_depth(4)
        .run();
    assert_eq!(report.limit_reached, Some(LimitReached::Depth(4)));
}
