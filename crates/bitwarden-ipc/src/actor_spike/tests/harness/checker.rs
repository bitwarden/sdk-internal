//! Runs the `stateright` model checker over a model, asserts which properties fail and which are
//! reached, and prints the shortest path to each failure.

use std::{
    collections::{HashMap, VecDeque},
    fmt::Debug,
    hash::Hash,
    time::Instant,
};

use stateright::{Checker, Expectation, Model, Property};

/// Checks every reachable state of `model`. Asserts that exactly the `always` properties in
/// `expected_failures` fail, and that the `sometimes` properties in `expected_reached` are
/// reached.
pub(crate) fn check<M>(model: M, expected_failures: &[&str], expected_reached: &[&str])
where
    M: Model + Clone + Send + Sync + 'static,
    M::State: Clone + Debug + Eq + Hash + Send + Sync,
    M::Action: Clone + Debug + PartialEq,
{
    let start = Instant::now();
    let checker = model.clone().checker().spawn_bfs().join();
    println!(
        "{} unique states, {} total, max depth {}, {:?}",
        checker.unique_state_count(),
        checker.state_count(),
        checker.max_depth(),
        start.elapsed()
    );
    let mut failures = Vec::new();
    let mut reached = Vec::new();
    for property in model.properties() {
        let found = checker.discovery(property.name).is_some();
        let is_always = matches!(property.expectation, Expectation::Always);
        println!(
            "  {}: {}",
            property.name,
            match (is_always, found) {
                (true, false) => "holds",
                (true, true) => "FAILS",
                (false, true) => "reached",
                (false, false) => "not reached",
            }
        );
        if !is_always {
            if found {
                reached.push(property.name);
            }
            continue;
        }
        if !found {
            continue;
        }
        failures.push(property.name);
        if let Property { condition, .. } = property
            && let Some(path) = shortest_violation(&model, condition)
        {
            println!("    shortest: {} steps", path.len());
            for (number, choice) in path.iter().enumerate() {
                println!("    {:>2}. {choice:?}", number + 1);
            }
        }
    }
    failures.sort();
    let mut expected: Vec<_> = expected_failures.to_vec();
    expected.sort();
    assert_eq!(failures, expected, "failing properties");
    for name in expected_reached {
        assert!(reached.contains(name), "{name} not reached");
    }
}

/// The choice that reached a state, and the state before it.
type Step<M> = (<M as Model>::Action, <M as Model>::State);

/// Searches breadth first for a shortest path to a state where `condition` is false.
/// `stateright` keeps the last path it finds, which is not always a shortest one.
fn shortest_violation<M>(model: &M, condition: fn(&M, &M::State) -> bool) -> Option<Vec<M::Action>>
where
    M: Model,
    M::State: Clone + Eq + Hash,
    M::Action: Clone,
{
    let initial = model.init_states().remove(0);
    let mut reached_from: HashMap<M::State, Option<Step<M>>> = HashMap::new();
    reached_from.insert(initial.clone(), None);
    let mut queue = VecDeque::from([initial]);
    let mut actions = Vec::new();
    while let Some(state) = queue.pop_front() {
        if !condition(model, &state) {
            let mut path = Vec::new();
            let mut current = state;
            while let Some(Some((action, previous))) = reached_from.get(&current).cloned() {
                path.push(action);
                current = previous;
            }
            path.reverse();
            return Some(path);
        }
        model.actions(&state, &mut actions);
        for action in actions.drain(..) {
            if let Some(next) = model.next_state(&state, action.clone())
                && !reached_from.contains_key(&next)
            {
                reached_from.insert(next.clone(), Some((action, state.clone())));
                queue.push_back(next);
            }
        }
    }
    None
}
