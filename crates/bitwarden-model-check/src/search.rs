//! The breadth-first search behind [`Checker::run`](super::Checker::run).

use std::time::Instant;

use rayon::prelude::*;

use super::{
    CheckReport, LimitReached, Limits, Model, Outcome, Path, Reads, Rule, RuleKind, RuleResult,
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

/// Where the search settled a rule: the first state or step that broke an `always` rule or
/// satisfied a `sometimes` rule.
enum Settled<Choice> {
    /// The state with this fingerprint settled a state rule.
    State(u64),
    /// The step from the state with fingerprint `parent` by `choice` settled a step rule.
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
    /// The indexes of the step rules that the step to this successor settles.
    settled_step_rules: Vec<usize>,
}

pub(super) fn run<M: Model>(
    model: &M,
    rules: &[Rule<M::Projection, M::ChoiceProjection>],
    limits: Limits,
) -> CheckReport<M> {
    let started = Instant::now();

    // Every state that the search found, with the 64-bit fingerprint of its canonical form as
    // the key. Two different states with the same fingerprint count as one state, so a collision
    // can hide a state. Below about six million states, the chance of a collision is less than
    // one in a million.
    let mut seen: FingerprintMap<Origin<M::Choice>> = FingerprintMap::default();
    // For each rule, in the order of the rules: the first state or step that settled the rule.
    let mut settled: Vec<Option<Settled<M::Choice>>> = rules.iter().map(|_| None).collect();
    // The number of expanded states with no successor.
    let mut end_states = 0;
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
    check_state_rules(model, rules, &current, &mut settled);

    let mut depth = 0;
    while !current.is_empty() && limit_reached.is_none() {
        if let Some(budget) = limits.time_budget
            && started.elapsed() >= budget
        {
            limit_reached = Some(LimitReached::Time(budget));
            break;
        }
        // At the depth limit, the search still expands the states of the last depth. It adds no
        // new state, but it checks the step rules on the steps between states that it found. So
        // when no state exists beyond the limit, every step rule is checked on every step.
        let at_depth_limit = limits.max_depth == Some(depth);

        // Compute the successors in parallel. `collect` keeps the order of `current`.
        let open_step_rules = open_rules(rules, &settled, |rule| rule.reads() == Reads::Step);
        let successors: Vec<Vec<Successor<M::Choice, M::State>>> = current
            .par_iter()
            .map(|pending| expand(model, rules, &open_step_rules, pending))
            .collect();
        end_states += check_end_states(model, rules, &current, &successors, &mut settled);

        // Add the successors in order, so that the first path to each state, and the first step
        // that settles each step rule, are the same in every run.
        let mut next = Vec::new();
        'merge: for successor in successors.into_iter().flatten() {
            let is_new = !seen.contains_key(&successor.fingerprint);
            if is_new && at_depth_limit {
                limit_reached = Some(LimitReached::Depth(depth));
                continue;
            }
            if is_new && seen.len() >= state_limit {
                limit_reached = Some(LimitReached::States(state_limit));
                break 'merge;
            }
            for index in successor.settled_step_rules {
                settled[index].get_or_insert_with(|| Settled::Step {
                    parent: successor.parent,
                    choice: successor.choice.clone(),
                });
            }
            if is_new {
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
        }
        if at_depth_limit || next.is_empty() {
            break;
        }
        depth += 1;
        check_state_rules(model, rules, &next, &mut settled);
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
                (RuleKind::Always, Some(settled)) => {
                    Outcome::Fails(shortest_path(model, &seen, settled))
                }
                (RuleKind::Sometimes, Some(settled)) => {
                    Outcome::Reached(shortest_path(model, &seen, settled))
                }
                (RuleKind::Sometimes, None) => Outcome::NotReached,
                (RuleKind::AtEnd, None) if end_states == 0 => Outcome::NoEndState,
                (RuleKind::AtEnd, None) => Outcome::Holds,
                (RuleKind::AtEnd, Some(settled)) => {
                    Outcome::Fails(shortest_path(model, &seen, settled))
                }
            },
        })
        .collect();

    CheckReport {
        states: seen.len(),
        depth,
        end_states,
        elapsed: started.elapsed(),
        limits,
        limit_reached,
        rules: results,
    }
}

/// The indexes of the rules that match `wanted` and that no state or step settled yet.
fn open_rules<Projection, Input, Choice>(
    rules: &[Rule<Projection, Input>],
    settled: &[Option<Settled<Choice>>],
    wanted: impl Fn(&Rule<Projection, Input>) -> bool,
) -> Vec<usize> {
    (0..rules.len())
        .filter(|&index| settled[index].is_none() && wanted(&rules[index]))
        .collect()
}

/// The successors of one state. While a step rule is open, it projects the state once, and each
/// successor and each choice once, and checks the open step rules on each step.
fn expand<M: Model>(
    model: &M,
    rules: &[Rule<M::Projection, M::ChoiceProjection>],
    open_step_rules: &[usize],
    pending: &Pending<M::State>,
) -> Vec<Successor<M::Choice, M::State>> {
    let before = (!open_step_rules.is_empty()).then(|| model.project(&pending.state));
    model
        .choices(&pending.state)
        .into_iter()
        .filter_map(|choice| {
            let state = model.apply(&pending.state, &choice)?;
            let settled_step_rules = match &before {
                Some(before) => {
                    let input = model.project_choice(&choice);
                    let after = model.project(&state);
                    open_step_rules
                        .iter()
                        .copied()
                        .filter(|&index| rules[index].is_settled_by_step(before, &input, &after))
                        .collect()
                }
                None => Vec::new(),
            };
            Some(Successor {
                parent: pending.fingerprint,
                fingerprint: fingerprint(&model.canonical(&state)),
                choice,
                state,
                settled_step_rules,
            })
        })
        .collect()
}

/// Checks every state at a new depth against the state rules that are not settled. For each
/// rule, it records the first of these states that settles the rule.
fn check_state_rules<M: Model>(
    model: &M,
    rules: &[Rule<M::Projection, M::ChoiceProjection>],
    states: &[Pending<M::State>],
    settled: &mut [Option<Settled<M::Choice>>],
) {
    let open = open_rules(rules, settled, |rule| {
        rule.reads() == Reads::State && rule.kind() != RuleKind::AtEnd
    });
    let states: Vec<&Pending<M::State>> = states.iter().collect();
    settle_by_states(model, rules, &open, &states, settled);
}

/// Finds the end states among `states`: the expanded states with no successor. Checks them
/// against the `at_end` rules that are not settled, and returns their number.
fn check_end_states<M: Model>(
    model: &M,
    rules: &[Rule<M::Projection, M::ChoiceProjection>],
    states: &[Pending<M::State>],
    successors: &[Vec<Successor<M::Choice, M::State>>],
    settled: &mut [Option<Settled<M::Choice>>],
) -> usize {
    let end_states: Vec<&Pending<M::State>> = states
        .iter()
        .zip(successors)
        .filter(|(_, successors)| successors.is_empty())
        .map(|(pending, _)| pending)
        .collect();
    let open = open_rules(rules, settled, |rule| rule.kind() == RuleKind::AtEnd);
    settle_by_states(model, rules, &open, &end_states, settled);
    end_states.len()
}

/// Checks `states` against the state rules `open`. For each rule, it records the first of these
/// states that settles the rule.
fn settle_by_states<M: Model>(
    model: &M,
    rules: &[Rule<M::Projection, M::ChoiceProjection>],
    open: &[usize],
    states: &[&Pending<M::State>],
    settled: &mut [Option<Settled<M::Choice>>],
) {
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
            settled[index].get_or_insert(Settled::State(pending.fingerprint));
        }
    }
}

/// Rebuilds the path to the state or step that settled a rule. It replays the choices of the path
/// from the initial state. The path to a step ends with the step.
fn shortest_path<M: Model>(
    model: &M,
    seen: &FingerprintMap<Origin<M::Choice>>,
    settled: Settled<M::Choice>,
) -> ShortestPath<M> {
    let (target, last_step) = match settled {
        Settled::State(target) => (target, None),
        Settled::Step { parent, choice } => (parent, Some(choice)),
    };
    let mut path = path_to(model, seen, target);
    if let Some(choice) = last_step {
        push_step(model, &mut path, choice);
    }
    let projection = format!("{:#?}", model.project(path.end_state()));
    ShortestPath { path, projection }
}

/// Rebuilds the path to the state with the fingerprint `target`.
fn path_to<M: Model>(model: &M, seen: &FingerprintMap<Origin<M::Choice>>, target: u64) -> Path<M> {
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
        push_step(model, &mut path, choice);
    }
    assert_eq!(
        fingerprint(&model.canonical(path.end_state())),
        target,
        "Model::apply must be deterministic: replaying a recorded path ends in another state"
    );
    path
}

fn push_step<M: Model>(model: &M, path: &mut Path<M>, choice: M::Choice) {
    let next = model
        .apply(path.end_state(), &choice)
        .expect("Model::apply must be deterministic: a rebuilt path has an impossible choice");
    path.push(model, choice, next);
}
