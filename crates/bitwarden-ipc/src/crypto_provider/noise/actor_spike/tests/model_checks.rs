//! Runs the model checker over [`TwoPeerModel`] with different timers and faults switched on.
//!
//! Each test explores every reachable state and asserts which properties fail. For a property
//! that fails, it prints the shortest path to a state that breaks it.

use std::{
    collections::{HashMap, VecDeque},
    time::Instant,
};

use stateright::{Checker, Expectation, Model, Property};

use super::model::{
    Choice, NO_ONE_SIDED_SESSION, NO_SEND_WAITS, OK_SENDS_ARE_DELIVERED, TwoPeerModel, World,
    describe,
};

/// Two sends per peer, no timers, no faults.
const NO_FAULTS: TwoPeerModel = TwoPeerModel {
    sends_per_peer: 2,
    timers: false,
    write_failures: false,
    writes_fail_after_sending: false,
    lossy_network: false,
    stops: false,
};

const WITH_TIMERS: TwoPeerModel = TwoPeerModel {
    timers: true,
    ..NO_FAULTS
};

#[test]
fn all_properties_hold_without_timers_or_faults() {
    assert_failures(NO_FAULTS, &[]);
}

#[test]
fn all_properties_hold_with_three_sends() {
    assert_failures(
        TwoPeerModel {
            sends_per_peer: 3,
            ..NO_FAULTS
        },
        &[],
    );
}

#[test]
fn all_properties_hold_with_handshake_timers() {
    assert_failures(WITH_TIMERS, &[]);
}

#[test]
fn all_properties_hold_with_timers_and_failed_writes() {
    assert_failures(
        TwoPeerModel {
            write_failures: true,
            ..WITH_TIMERS
        },
        &[],
    );
}

#[test]
fn all_properties_hold_with_timers_failed_writes_and_three_sends() {
    assert_failures(
        TwoPeerModel {
            sends_per_peer: 3,
            write_failures: true,
            ..WITH_TIMERS
        },
        &[],
    );
}

/// A backend that reports a failure for a frame that went out breaks the delivery guarantees:
/// the session acts as if the peer never got the frame. This is why a backend's writes must
/// either go out and succeed, or fail and not go out.
#[test]
fn writes_that_fail_after_sending_break_delivery_but_not_order() {
    assert_failures(
        TwoPeerModel {
            writes_fail_after_sending: true,
            ..WITH_TIMERS
        },
        &[OK_SENDS_ARE_DELIVERED, NO_ONE_SIDED_SESSION],
    );
}

/// A stopped client cuts its pending writes, so sends can stay waiting forever and a session can
/// be one-sided. The keys of the two peers still never disagree.
#[test]
fn stopped_clients_leave_sends_waiting_but_keys_agree() {
    assert_failures(
        TwoPeerModel {
            stops: true,
            ..WITH_TIMERS
        },
        &[OK_SENDS_ARE_DELIVERED, NO_ONE_SIDED_SESSION, NO_SEND_WAITS],
    );
}

/// There are no acknowledgements, so on a network that loses frames a send that returned `Ok`
/// says nothing about delivery. Delivered payloads still arrive in order.
#[test]
fn lossy_network_breaks_delivery_but_not_order() {
    assert_failures(
        TwoPeerModel {
            lossy_network: true,
            ..WITH_TIMERS
        },
        &[OK_SENDS_ARE_DELIVERED, NO_ONE_SIDED_SESSION],
    );
}

/// Checks every reachable state of `model`. Asserts that exactly the `always` properties in
/// `expected_failures` fail, and that every `sometimes` property is reached.
fn assert_failures(model: TwoPeerModel, expected_failures: &[&str]) {
    let mut failures = check(model);
    failures.sort();
    let mut expected: Vec<_> = expected_failures.to_vec();
    expected.sort();
    assert_eq!(failures, expected, "{model:?}");
}

/// Runs the model checker and returns the names of the properties that fail. Prints a summary
/// and, for each failed `always` property, the shortest path that breaks it.
fn check(model: TwoPeerModel) -> Vec<&'static str> {
    let start = Instant::now();
    let checker = model.checker().spawn_bfs().join();
    println!(
        "{model:?}: {} unique states, {} total, max depth {}, {:?}",
        checker.unique_state_count(),
        checker.state_count(),
        checker.max_depth(),
        start.elapsed()
    );
    let mut failures = Vec::new();
    for property in model.properties() {
        let found = checker.discovery(property.name).is_some();
        let is_always = matches!(property.expectation, Expectation::Always);
        // `discovery` finds a violation for `always` and an example for `sometimes`.
        let holds = if is_always { !found } else { found };
        println!("  {}: {}", property.name, if holds { "ok" } else { "FAIL" });
        if holds {
            continue;
        }
        failures.push(property.name);
        if let Property {
            condition,
            expectation: Expectation::Always,
            ..
        } = property
            && let Some(path) = shortest_violation(&model, condition)
        {
            println!("    shortest: {} steps", path.len());
            for (number, (choice, world)) in path.iter().enumerate() {
                println!(
                    "    {:>2}. {:<28} {}",
                    number + 1,
                    format!("{choice:?}"),
                    describe(world)
                );
            }
        }
    }
    failures
}

/// Searches breadth first for a shortest path to a state where `condition` is false.
/// `stateright` keeps the last path it finds, which is not always a shortest one.
fn shortest_violation(
    model: &TwoPeerModel,
    condition: fn(&TwoPeerModel, &World) -> bool,
) -> Option<Vec<(Choice, World)>> {
    let initial = model.init_states().remove(0);
    let mut reached_from: HashMap<World, Option<(Choice, World)>> = HashMap::new();
    reached_from.insert(initial.clone(), None);
    let mut queue = VecDeque::from([initial]);
    let mut choices = Vec::new();
    while let Some(world) = queue.pop_front() {
        if !condition(model, &world) {
            let mut path = Vec::new();
            let mut current = world;
            while let Some(Some((choice, previous))) = reached_from.get(&current).cloned() {
                path.push((choice, current));
                current = previous;
            }
            path.reverse();
            return Some(path);
        }
        model.actions(&world, &mut choices);
        for choice in choices.drain(..) {
            if let Some(next) = model.next_state(&world, choice)
                && !reached_from.contains_key(&next)
            {
                reached_from.insert(next.clone(), Some((choice, world.clone())));
                queue.push_back(next);
            }
        }
    }
    None
}
