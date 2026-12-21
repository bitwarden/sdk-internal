//! A counter with an upper bound, written without the harness macros.

use bitwarden_test::model_check::{Checker, LimitReached, Model, Outcome, Rule, RuleKind};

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
pub struct CounterSnapshot {
    pub count: u32,
}

impl Model for Counter {
    type State = u32;
    type Choice = CounterChoice;
    type Snapshot = CounterSnapshot;

    fn initial_states(&self) -> Vec<u32> {
        vec![0]
    }

    fn choices(&self, _state: &u32, choices: &mut Vec<CounterChoice>) {
        choices.push(CounterChoice::Increment);
        choices.push(CounterChoice::Reset);
    }

    fn apply(&self, state: &u32, choice: &CounterChoice) -> Option<u32> {
        match choice {
            CounterChoice::Increment if *state < self.bound => Some(state + 1),
            CounterChoice::Reset if *state > 0 => Some(0),
            CounterChoice::Increment | CounterChoice::Reset => None,
        }
    }

    fn snapshot(&self, state: &u32) -> CounterSnapshot {
        CounterSnapshot { count: *state }
    }

    fn describe(&self, choice: &CounterChoice) -> String {
        match choice {
            CounterChoice::Increment => "count up".to_owned(),
            CounterChoice::Reset => "reset to 0".to_owned(),
        }
    }
}

pub fn counter_rules(bound: u32) -> Vec<Rule<CounterSnapshot>> {
    vec![
        Rule::always(
            "within_bound",
            "The counter never exceeds its bound.",
            move |snapshot: &CounterSnapshot| snapshot.count <= bound,
        ),
        Rule::sometimes(
            "reaches_bound",
            "The counter can reach its bound.",
            move |snapshot: &CounterSnapshot| snapshot.count == bound,
        ),
    ]
}

#[test]
fn every_state_is_found_and_the_rules_hold() {
    let report = Checker::new(Counter { bound: 5 })
        .rules(counter_rules(5))
        .run();

    assert_eq!(report.states, 6);
    assert_eq!(report.depth, 5);
    assert!(report.is_complete());
    report.assert().reaches(["reaches_bound"]).others_hold();
}

#[test]
fn a_failing_rule_reports_its_shortest_path() {
    let report = Checker::new(Counter { bound: 5 })
        .rule(Rule::always(
            "stays_below_three",
            "The counter stays below 3.",
            |snapshot: &CounterSnapshot| snapshot.count < 3,
        ))
        .run();

    let result = report.rule("stays_below_three").expect("the rule exists");
    assert_eq!(result.kind, RuleKind::Always);
    let Outcome::Fails(example) = &result.outcome else {
        panic!("the rule should fail: {report}");
    };
    assert_eq!(
        example.path.choices().cloned().collect::<Vec<_>>(),
        vec![CounterChoice::Increment; 3]
    );
    assert_eq!(*example.path.end_state(), 3);
    assert_eq!(
        example.path.to_string(),
        "1. count up\n2. count up\n3. count up\n"
    );
    report.assert().fails(["stays_below_three"]).others_hold();
}

#[test]
fn the_report_prints_results_and_failing_paths() {
    let report = Checker::new(Counter { bound: 2 })
        .rules(counter_rules(2))
        .rule(Rule::always(
            "never_two",
            "The counter never shows 2.",
            |snapshot: &CounterSnapshot| snapshot.count != 2,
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
#[should_panic(expected = "`within_bound` was expected to fail, but it holds.")]
fn the_assertion_panics_when_an_expected_failure_holds() {
    Checker::new(Counter { bound: 2 })
        .rules(counter_rules(2))
        .run()
        .assert()
        .fails(["within_bound"])
        .others_hold();
}

#[test]
#[should_panic(expected = "`never_two` fails.\n  Decision: The counter never shows 2.")]
fn the_assertion_panics_with_the_decision_of_an_unexpected_failure() {
    Checker::new(Counter { bound: 2 })
        .rule(Rule::always(
            "never_two",
            "The counter never shows 2.",
            |snapshot: &CounterSnapshot| snapshot.count != 2,
        ))
        .run()
        .assert()
        .others_hold();
}

#[test]
#[should_panic(expected = "`reaches_bound` was expected to be reached")]
fn the_assertion_panics_when_a_sometimes_rule_is_not_reached() {
    // With a depth limit of 1, the search cannot reach the bound of 2.
    Checker::new(Counter { bound: 2 })
        .rules(counter_rules(2))
        .max_depth(1)
        .run()
        .assert()
        .reaches(["reaches_bound"])
        .others_hold();
}

#[test]
#[should_panic(expected = "`no_such_rule` is listed in `fails`, but no rule has this name.")]
fn the_assertion_panics_on_an_unknown_rule_name() {
    Checker::new(Counter { bound: 2 })
        .rules(counter_rules(2))
        .run()
        .assert()
        .fails(["no_such_rule"])
        .others_hold();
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
