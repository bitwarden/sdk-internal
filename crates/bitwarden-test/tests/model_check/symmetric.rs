//! Two identical actors. The canonical form counts a state and its mirror image as one state.

use bitwarden_test::model_check::{CheckReport, Checker, Finite, Model, Outcome, rules};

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
    pub symmetry: Symmetry,
}

/// Whether the canonical form of a state reduces the symmetry of the two actors.
#[derive(Clone, Copy)]
pub enum Symmetry {
    /// Every state is its own canonical form.
    Kept,
    /// A state and its mirror image have the same canonical form.
    Reduced,
}

#[derive(Debug)]
pub struct TwoCountersProjection {
    counts: [u8; 2],
    bound: u8,
}

impl Model for TwoCounters {
    type State = [u8; 2];
    type Choice = ActorChoice;
    type Projection = TwoCountersProjection;
    type ChoiceProjection = ();

    fn initial_states(&self) -> Vec<[u8; 2]> {
        vec![[0, 0]]
    }

    fn choices(&self, _state: &[u8; 2]) -> Vec<ActorChoice> {
        ActorChoice::all()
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

    fn project(&self, state: &[u8; 2]) -> TwoCountersProjection {
        TwoCountersProjection {
            counts: *state,
            bound: self.bound,
        }
    }

    fn project_choice(&self, _choice: &Self::Choice) {}

    fn canonical(&self, state: &[u8; 2]) -> [u8; 2] {
        match self.symmetry {
            Symmetry::Kept => *state,
            Symmetry::Reduced => {
                let mut sorted = *state;
                sorted.sort();
                sorted
            }
        }
    }
}

rules! {
    pub TwoCountersRules for TwoCountersProjection;
    /// The two actors never both reach the bound.
    always not_both_at_bound: |s| s.counts.iter().any(|count| *count < s.bound);
    /// One actor can reach the bound. Without this, `not_both_at_bound` could hold only because
    /// no actor counts up.
    sometimes one_at_bound: |s| s.counts.contains(&s.bound);
}

pub fn run(symmetry: Symmetry) -> CheckReport<TwoCounters> {
    Checker::new(TwoCounters { bound: 9, symmetry })
        .rules(
            TwoCountersRules::all_rules().with_failing_exception(TwoCountersRules::NotBothAtBound),
        )
        .run()
}

#[test]
fn canonical_forms_count_mirror_images_once() {
    let full = run(Symmetry::Kept);
    let reduced = run(Symmetry::Reduced);

    // 10 x 10 ordered pairs, and 10 * 11 / 2 unordered pairs.
    assert_eq!(full.states, 100);
    assert_eq!(reduced.states, 55);
    assert_eq!(full.depth, reduced.depth);
    for report in [&full, &reduced] {
        report.assert_all_pass();
    }
}

#[test]
fn paths_found_with_canonical_forms_are_real_executions() {
    let reduced = run(Symmetry::Reduced);
    let Outcome::Fails(shortest) = &reduced
        .rule(TwoCountersRules::NotBothAtBound)
        .expect("rule exists")
        .outcome
    else {
        panic!("not_both_at_bound should fail: {reduced}");
    };
    assert_eq!(shortest.path.len(), 18);

    // A replay of the choices in the model without symmetry reduction ends in the same state.
    let model = TwoCounters {
        bound: 9,
        symmetry: Symmetry::Kept,
    };
    let mut state = [0, 0];
    for choice in shortest.path.choices() {
        state = model
            .apply(&state, choice)
            .expect("each choice is possible");
    }
    assert_eq!(state, [9, 9]);
    assert_eq!(*shortest.path.end_state(), [9, 9]);
}
