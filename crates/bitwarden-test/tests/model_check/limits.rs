//! When a search reaches a limit, the report says so and does not claim a full proof.
//! `assert_all_pass` fails, and `assert_all_pass_within_limits` checks the rules within the limit.

use std::time::Duration;

use bitwarden_test::model_check::{Checker, Finite, LimitReached, Limits, Model};

use crate::counter::{Counter, CounterRules, counter_rules};

#[test]
fn a_state_limit_stops_the_search_and_the_report_says_so() {
    let report = Checker::new(Counter { bound: 1000 })
        .rules(counter_rules(1000).with_unreachable_exception(CounterRules::ReachesBound))
        .max_states(100)
        .run();

    assert_eq!(report.states, 100);
    assert_eq!(report.limit_reached, Some(LimitReached::States(100)));
    assert!(!report.is_complete());
    let text = report.to_string();
    assert!(
        text.contains(
            "The search stopped at the limit of 100 states. Results hold only within this limit."
        ),
        "{text}"
    );
    assert!(
        text.contains("within_bound   holds within limits"),
        "{text}"
    );
    assert!(
        text.contains("reaches_bound  NOT REACHED within limits"),
        "{text}"
    );
    assert!(!text.contains("every reachable state"), "{text}");
    report.assert_all_pass_within_limits();
}

#[test]
fn a_depth_limit_stops_the_search_and_the_report_says_so() {
    let report = Checker::new(Counter { bound: 1000 })
        .rules(counter_rules(1000))
        .max_depth(10)
        .run();

    assert_eq!(report.states, 11);
    assert_eq!(report.depth, 10);
    assert_eq!(report.limit_reached, Some(LimitReached::Depth(10)));
    assert!(report.to_string().contains("the depth limit of 10 steps"));
}

#[test]
fn a_time_budget_stops_the_search_and_the_report_says_so() {
    let report = Checker::new(Counter { bound: 1000 })
        .rules(counter_rules(1000))
        .time_budget(Duration::ZERO)
        .run();

    assert_eq!(report.states, 1);
    assert_eq!(
        report.limit_reached,
        Some(LimitReached::Time(Duration::ZERO))
    );
}

/// An infinite binary tree: every state has two children.
struct BinaryTree;

impl Model for BinaryTree {
    type State = u64;
    type Choice = bool;
    type Projection = u64;
    type ChoiceProjection = ();

    fn initial_states(&self) -> Vec<u64> {
        vec![0]
    }

    fn choices(&self, _state: &u64) -> Vec<bool> {
        bool::all()
    }

    fn apply(&self, state: &u64, choice: &bool) -> Option<u64> {
        state.checked_mul(2)?.checked_add(1 + u64::from(*choice))
    }

    fn project(&self, state: &u64) -> u64 {
        *state
    }

    fn project_choice(&self, _choice: &Self::Choice) {}
}

#[test]
fn the_default_state_limit_stops_an_unbounded_model() {
    let report = Checker::new(BinaryTree).run();

    assert_eq!(report.states, Limits::DEFAULT_MAX_STATES);
    assert_eq!(
        report.limit_reached,
        Some(LimitReached::States(Limits::DEFAULT_MAX_STATES))
    );
    // Depths 0 to 18 contain 2^19 - 1 = 524,287 states, so the search stops at depth 19.
    assert_eq!(report.depth, 19);
}

/// A counter with a bound of 1000. Its rules pass within each limit of these tests: the search does
/// not reach the bound, and the unreachable exception says that it must not.
fn bounded_counter() -> Checker<Counter> {
    Checker::new(Counter { bound: 1000 })
        .rules(counter_rules(1000).with_unreachable_exception(CounterRules::ReachesBound))
}

#[test]
#[should_panic(
    expected = "The search stopped at the limit of 100 states, after it found 100 \
                           states. So the rules are not proven for this model.\n\
                           - To prove the rules, raise or remove the limit.\n\
                           - When a bounded check is what the test means, call \
                           `assert_all_pass_within_limits()`."
)]
fn a_state_limit_fails_the_assertion() {
    bounded_counter().max_states(100).run().assert_all_pass();
}

#[test]
#[should_panic(
    expected = "The search stopped at the depth limit of 10 steps, after it found 11 \
                           states."
)]
fn a_depth_limit_fails_the_assertion() {
    bounded_counter().max_depth(10).run().assert_all_pass();
}

#[test]
#[should_panic(expected = "The search stopped at the time budget of 0ns, after it found 1 state.")]
fn a_time_budget_fails_the_assertion() {
    bounded_counter()
        .time_budget(Duration::ZERO)
        .run()
        .assert_all_pass();
}

#[test]
fn every_limit_passes_the_assertion_within_limits() {
    bounded_counter()
        .max_states(100)
        .run()
        .assert_all_pass_within_limits();
    bounded_counter()
        .max_depth(10)
        .run()
        .assert_all_pass_within_limits();
    bounded_counter()
        .time_budget(Duration::ZERO)
        .run()
        .assert_all_pass_within_limits();
}

#[test]
#[should_panic(expected = "Not every rule passes:\n\n- `reaches_bound` is not reached")]
fn a_limit_does_not_hide_the_problems_of_the_rules() {
    Checker::new(Counter { bound: 1000 })
        .rules(counter_rules(1000))
        .max_depth(10)
        .run()
        .assert_all_pass();
}
