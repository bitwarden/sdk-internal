//! A step rule reads the projection before and after one step. The search checks it on every step
//! that it takes, also on a step to a state that it found before.

use bitwarden_test::model_check::{Checker, Outcome, Reads, Rule, World, rules};

use crate::counter::{Counter, CounterChoice, CounterProjection};

rules! {
    /// The step rules of the counter.
    CounterStepRules for CounterProjection;
    /// The counter never counts down. It fails, because a reset counts down to 0.
    always step never_counts_down: |before, after| after.count >= before.count;
    /// The counter can reset from 2. The reset leads to 0, a state that the search found before.
    sometimes step resets_from_two: |before, after| before.count == 2 && after.count == 0;
}

#[test]
fn a_step_rule_reports_a_path_that_ends_with_the_matching_step() {
    let report = Checker::new(Counter { bound: 3 })
        .rules(
            CounterStepRules::all_rules().with_failing_exception(CounterStepRules::NeverCountsDown),
        )
        .run();

    let Outcome::Fails(shortest) = &report
        .rule(CounterStepRules::NeverCountsDown)
        .expect("the rule exists")
        .outcome
    else {
        panic!("never_counts_down should fail:\n{report}");
    };
    assert_eq!(
        shortest.path.choices().cloned().collect::<Vec<_>>(),
        vec![CounterChoice::Increment, CounterChoice::Reset]
    );
    assert!(shortest.projection.contains("count: 0"), "{report}");

    let Outcome::Reached(shortest) = &report
        .rule(CounterStepRules::ResetsFromTwo)
        .expect("the rule exists")
        .outcome
    else {
        panic!("resets_from_two should be reached:\n{report}");
    };
    assert_eq!(
        shortest.path.to_string(),
        "1. count up\n2. count up\n3. reset to 0\n"
    );
    report.assert_all_pass();
}

#[test]
fn a_step_rule_is_checked_on_a_step_back_to_the_same_state() {
    // Pressing `false` leaves the light as it is: a step from a state back to itself.
    let world = World::single(false, |on: &bool, press: &bool| *on || *press).state_as_projection();
    let stays_off = Rule::sometimes_step(
        "stays_off",
        "The light can stay off for one step.",
        |before: &bool, after: &bool| !*before && !*after,
    );

    let report = Checker::new(world).rule(stays_off.clone()).run();

    let Outcome::Reached(shortest) = &report.rule(&stays_off).expect("the rule exists").outcome
    else {
        panic!("stays_off should be reached:\n{report}");
    };
    assert_eq!(shortest.path.to_string(), "1. false\n");
}

#[test]
fn at_the_depth_limit_the_search_checks_the_steps_between_states_that_it_found() {
    // The counter has 3 states, at depths 0 to 2. The reset from 2 starts at the depth limit, and
    // leads to a state that the search found. So the search is complete, and checks that step.
    let report = Checker::new(Counter { bound: 2 })
        .rules(
            CounterStepRules::all_rules().with_failing_exception(CounterStepRules::NeverCountsDown),
        )
        .max_depth(2)
        .run();

    assert!(report.is_complete(), "{report}");
    report.assert_all_pass();
}

#[test]
fn step_rules_give_the_same_report_on_one_or_many_threads() {
    let run = |threads| {
        Checker::new(Counter { bound: 20 })
            .rules(CounterStepRules::all_rules())
            .threads(threads)
            .run()
    };

    assert_eq!(run(1).rules, run(8).rules);
}

#[test]
fn a_rule_says_what_it_reads() {
    let rules = CounterStepRules::all_rules::<()>();
    assert_eq!(rules.rules()[0].reads(), Reads::Step);
    assert!(!rules.rules()[0].check_step(
        &CounterProjection { count: 2 },
        &(),
        &CounterProjection { count: 0 }
    ));
}

#[test]
#[should_panic(expected = "`never_counts_down` is a step rule: use `check_step`")]
fn checking_one_state_with_a_step_rule_panics() {
    CounterStepRules::all_rules::<()>().rules()[0].check(&CounterProjection { count: 0 });
}
