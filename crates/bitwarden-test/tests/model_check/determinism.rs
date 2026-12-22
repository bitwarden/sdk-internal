//! The same model gives the same report in every run, with any number of threads.

use bitwarden_test::model_check::{CheckReport, Checker, Model};

use crate::{
    lossy_channel::{LossyChannel, LossyChannelRules},
    symmetric::{Symmetry, TwoCounters, TwoCountersRules},
};

fn assert_same<M: Model>(left: &CheckReport<M>, right: &CheckReport<M>) {
    assert_eq!(left.states, right.states);
    assert_eq!(left.depth, right.depth);
    assert_eq!(left.limit_reached, right.limit_reached);
    assert_eq!(left.rules, right.rules);
}

#[test]
fn the_lossy_channel_gives_the_same_report_on_one_or_many_threads() {
    let checker = Checker::new(LossyChannel { messages: 6 }).rules(LossyChannelRules::all_rules());
    let default_pool = checker.run();
    let again = checker.run();
    let one_thread = Checker::new(LossyChannel { messages: 6 })
        .rules(LossyChannelRules::all_rules())
        .threads(1)
        .run();
    let eight_threads = Checker::new(LossyChannel { messages: 6 })
        .rules(LossyChannelRules::all_rules())
        .threads(8)
        .run();

    // The sum over s = 0..=6 of 2^(s + 1) - 1.
    assert_eq!(default_pool.states, 247);
    assert_same(&default_pool, &again);
    assert_same(&default_pool, &one_thread);
    assert_same(&default_pool, &eight_threads);
}

#[test]
fn a_state_limit_cuts_at_the_same_state_on_one_or_many_threads() {
    let checker = |threads| {
        Checker::new(TwoCounters {
            bound: 40,
            symmetry: Symmetry::Reduced,
        })
        .rules(TwoCountersRules::all_rules())
        .max_states(300)
        .threads(threads)
        .run()
    };
    let one_thread = checker(1);
    let eight_threads = checker(8);

    assert_eq!(one_thread.states, 300);
    assert_same(&one_thread, &eight_threads);
}
