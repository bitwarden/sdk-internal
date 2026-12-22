//! The breadth-first search behind [`Checker::run`](super::Checker::run).

use std::time::Instant;

use rayon::prelude::*;

use super::{
    CheckReport, LimitReached, Limits, Model, Outcome, Path, Rule, RuleKind, RuleResult,
    ShortestPath,
    fingerprint::{FingerprintMap, fingerprint},
};

/// How the search first reached a state.
enum Origin<Choice> {
    /// The state is the initial state at this index.
    Initial(usize),
    /// The state follows the state with fingerprint `parent` by `choice`.
    Step { parent: u64, choice: Choice },
}

/// A state the search must still expand, with its fingerprint.
struct Pending<State> {
    fingerprint: u64,
    state: State,
}

/// A successor computed in parallel, before it is merged into the seen states.
struct Successor<Choice, State> {
    parent: u64,
    choice: Choice,
    fingerprint: u64,
    state: State,
}

pub(super) fn run<M: Model>(
    model: &M,
    rules: &[Rule<M::Projection>],
    limits: Limits,
) -> CheckReport<M> {
    let started = Instant::now();

    // Every state that the search found, with the 64-bit fingerprint of its canonical form as
    // the key. Two different states with the same fingerprint count as one state, so a collision
    // can hide a state. Below about six million states, the chance of a collision is less than
    // one in a million.
    let mut seen: FingerprintMap<Origin<M::Choice>> = FingerprintMap::default();
    // For each rule, in the order of the rules: the fingerprint of the first state that settled
    // the rule.
    let mut settled: Vec<Option<u64>> = vec![None; rules.len()];
    let mut limit_reached = None;
    let state_limit = limits.max_states.unwrap_or(usize::MAX);

    // The states at the current depth.
    let mut current = Vec::new();
    for (index, state) in model.initial_states().into_iter().enumerate() {
        let fingerprint = fingerprint(&model.canonical(&state));
        if seen.contains_key(&fingerprint) {
            continue;
        }
        if seen.len() >= state_limit {
            limit_reached = Some(LimitReached::States(state_limit));
            break;
        }
        seen.insert(fingerprint, Origin::Initial(index));
        current.push(Pending { fingerprint, state });
    }
    check_rules(model, rules, &current, &mut settled);

    let mut depth = 0;
    while !current.is_empty() && limit_reached.is_none() {
        if let Some(budget) = limits.time_budget
            && started.elapsed() >= budget
        {
            limit_reached = Some(LimitReached::Time(budget));
            break;
        }
        if limits.max_depth == Some(depth) {
            if has_unseen_successor(model, &current, &seen) {
                limit_reached = Some(LimitReached::Depth(depth));
            }
            break;
        }

        // Compute the successors in parallel. `collect` keeps the order of `current`.
        let successors: Vec<Vec<Successor<M::Choice, M::State>>> = current
            .par_iter()
            .map(|pending| expand(model, pending))
            .collect();

        // Add the successors in order, so that the first path to each state is the same in every
        // run.
        let mut next = Vec::new();
        'merge: for successor in successors.into_iter().flatten() {
            if seen.contains_key(&successor.fingerprint) {
                continue;
            }
            if seen.len() >= state_limit {
                limit_reached = Some(LimitReached::States(state_limit));
                break 'merge;
            }
            seen.insert(
                successor.fingerprint,
                Origin::Step {
                    parent: successor.parent,
                    choice: successor.choice,
                },
            );
            next.push(Pending {
                fingerprint: successor.fingerprint,
                state: successor.state,
            });
        }
        if next.is_empty() {
            break;
        }
        depth += 1;
        check_rules(model, rules, &next, &mut settled);
        current = next;
    }

    let results = rules
        .iter()
        .zip(settled)
        .map(|(rule, settled)| RuleResult {
            name: rule.name().to_owned(),
            kind: rule.kind(),
            decision: rule.decision().to_owned(),
            expectation: rule.expectation(),
            outcome: match (rule.kind(), settled) {
                (RuleKind::Always, None) => Outcome::Holds,
                (RuleKind::Always, Some(target)) => {
                    Outcome::Fails(shortest_path(model, &seen, target))
                }
                (RuleKind::Sometimes, Some(target)) => {
                    Outcome::Reached(shortest_path(model, &seen, target))
                }
                (RuleKind::Sometimes, None) => Outcome::NotReached,
            },
        })
        .collect();

    CheckReport {
        states: seen.len(),
        depth,
        elapsed: started.elapsed(),
        limits,
        limit_reached,
        rules: results,
    }
}

fn expand<M: Model>(model: &M, pending: &Pending<M::State>) -> Vec<Successor<M::Choice, M::State>> {
    model
        .choices(&pending.state)
        .into_iter()
        .filter_map(|choice| {
            let state = model.apply(&pending.state, &choice)?;
            Some(Successor {
                parent: pending.fingerprint,
                fingerprint: fingerprint(&model.canonical(&state)),
                choice,
                state,
            })
        })
        .collect()
}

/// True when some state in `states` has a successor the search has not seen.
fn has_unseen_successor<M: Model>(
    model: &M,
    states: &[Pending<M::State>],
    seen: &FingerprintMap<Origin<M::Choice>>,
) -> bool {
    states.par_iter().any(|pending| {
        model.choices(&pending.state).iter().any(|choice| {
            model
                .apply(&pending.state, choice)
                .is_some_and(|state| !seen.contains_key(&fingerprint(&model.canonical(&state))))
        })
    })
}

/// Checks every state at a new depth against the rules that are not settled. For each rule, it
/// records the first of these states that settles the rule.
fn check_rules<M: Model>(
    model: &M,
    rules: &[Rule<M::Projection>],
    states: &[Pending<M::State>],
    settled: &mut [Option<u64>],
) {
    let open: Vec<usize> = (0..rules.len())
        .filter(|&index| settled[index].is_none())
        .collect();
    if open.is_empty() || states.is_empty() {
        return;
    }
    let settled_by_state: Vec<Vec<usize>> = states
        .par_iter()
        .map(|pending| {
            let projection = model.project(&pending.state);
            open.iter()
                .copied()
                .filter(|&index| rules[index].is_settled_by(&projection))
                .collect()
        })
        .collect();
    for (pending, rule_indexes) in states.iter().zip(settled_by_state) {
        for index in rule_indexes {
            settled[index].get_or_insert(pending.fingerprint);
        }
    }
}

/// Rebuilds the path to the state with the fingerprint `target`. It replays the choices of the
/// path from the initial state.
fn shortest_path<M: Model>(
    model: &M,
    seen: &FingerprintMap<Origin<M::Choice>>,
    target: u64,
) -> ShortestPath<M> {
    let mut choices = Vec::new();
    let mut current = target;
    let initial_index = loop {
        match seen.get(&current) {
            Some(Origin::Initial(index)) => break *index,
            Some(Origin::Step { parent, choice }) => {
                choices.push(choice.clone());
                current = *parent;
            }
            None => unreachable!("every recorded parent is a seen state"),
        }
    };
    choices.reverse();

    let initial = model
        .initial_states()
        .into_iter()
        .nth(initial_index)
        .expect("Model::initial_states must return the same states every time");
    let mut path = Path::new(initial);
    for choice in choices {
        let next = model
            .apply(path.end_state(), &choice)
            .expect("Model::apply must be deterministic: a rebuilt path has an impossible choice");
        path.push(model, choice, next);
    }
    assert_eq!(
        fingerprint(&model.canonical(path.end_state())),
        target,
        "Model::apply must be deterministic: replaying a recorded path ends in another state"
    );
    let projection = format!("{:#?}", model.project(path.end_state()));
    ShortestPath { path, projection }
}
