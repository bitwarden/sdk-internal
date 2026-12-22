//! When a search reaches a limit, the report says so and does not claim a full proof.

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
    report.assert_all_pass();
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
