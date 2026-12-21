//! Two identical actors. The canonical form counts a state and its mirror image as one state.

use bitwarden_test::model_check::{Checker, Finite, Model, Outcome, Report, Rule, rules};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Finite)]
pub enum Actor {
    First,
    Second,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
pub enum ActorChoice {
    CountUp(Actor),
}

/// Two actors, each with a counter from 0 to `bound`.
#[derive(Clone)]
pub struct TwoCounters {
    pub bound: u8,
    pub symmetry_reduction: bool,
}

#[derive(Debug)]
pub struct TwoCountersSnapshot {
    counts: [u8; 2],
    bound: u8,
}

impl Model for TwoCounters {
    type State = [u8; 2];
    type Choice = ActorChoice;
    type Snapshot = TwoCountersSnapshot;

    fn initial_states(&self) -> Vec<[u8; 2]> {
        vec![[0, 0]]
    }

    fn choices(&self, _state: &[u8; 2], choices: &mut Vec<ActorChoice>) {
        choices.extend(ActorChoice::all());
    }

    fn apply(&self, state: &[u8; 2], choice: &ActorChoice) -> Option<[u8; 2]> {
        let ActorChoice::CountUp(actor) = choice;
        let index = match actor {
            Actor::First => 0,
            Actor::Second => 1,
        };
        let mut next = *state;
        if next[index] == self.bound {
            return None;
        }
        next[index] += 1;
        Some(next)
    }

    fn snapshot(&self, state: &[u8; 2]) -> TwoCountersSnapshot {
        TwoCountersSnapshot {
            counts: *state,
            bound: self.bound,
        }
    }

    fn canonical(&self, state: &[u8; 2]) -> [u8; 2] {
        if self.symmetry_reduction {
            let mut sorted = *state;
            sorted.sort();
            sorted
        } else {
            *state
        }
    }
}

pub fn two_counter_rules() -> Vec<Rule<TwoCountersSnapshot>> {
    rules! { for TwoCountersSnapshot;
        /// The two actors never both reach the bound.
        always not_both_at_bound: |s| s.counts.iter().any(|count| *count < s.bound);
        /// One actor can reach the bound.
        sometimes one_at_bound: |s| s.counts.contains(&s.bound);
    }
}

pub fn run(symmetry_reduction: bool) -> Report<TwoCounters> {
    Checker::new(TwoCounters {
        bound: 9,
        symmetry_reduction,
    })
    .rules(two_counter_rules())
    .run()
}

#[test]
fn canonical_forms_count_mirror_images_once() {
    let full = run(false);
    let reduced = run(true);

    // 10 x 10 ordered pairs, and 10 * 11 / 2 unordered pairs.
    assert_eq!(full.states, 100);
    assert_eq!(reduced.states, 55);
    assert_eq!(full.depth, reduced.depth);
    for report in [&full, &reduced] {
        report
            .assert()
            .fails(["not_both_at_bound"])
            .reaches(["one_at_bound"])
            .others_hold();
    }
}

#[test]
fn paths_found_with_canonical_forms_are_real_executions() {
    let reduced = run(true);
    let Outcome::Fails(example) = &reduced
        .rule("not_both_at_bound")
        .expect("rule exists")
        .outcome
    else {
        panic!("not_both_at_bound should fail: {reduced}");
    };
    assert_eq!(example.path.len(), 18);

    // A replay of the choices in the model without symmetry reduction ends in the same state.
    let model = TwoCounters {
        bound: 9,
        symmetry_reduction: false,
    };
    let mut state = [0, 0];
    for choice in example.path.choices() {
        state = model
            .apply(&state, choice)
            .expect("each choice is possible");
    }
    assert_eq!(state, [9, 9]);
    assert_eq!(*example.path.end_state(), [9, 9]);
}
