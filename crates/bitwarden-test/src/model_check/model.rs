use std::{fmt::Debug, hash::Hash};

/// A component written as a plain state machine, together with its environment.
///
/// The checker starts from [`initial_states`](Model::initial_states), asks for the
/// [`choices`](Model::choices) in each state, and calls [`apply`](Model::apply) to get the next
/// state. A test usually implements this trait on a small configuration struct ("two peers, two
/// sends each, the network may drop frames") and delegates [`apply`](Model::apply) to the real
/// component's step function.
///
/// The checker runs [`choices`](Model::choices), [`apply`](Model::apply), and
/// [`snapshot`](Model::snapshot) on several threads at once, so the model must be `Sync`.
pub trait Model: Sync {
    /// The complete state of the component and its environment. Two states that compare equal
    /// must behave the same from then on.
    type State: Clone + Eq + Hash + Debug + Send + Sync;

    /// One thing that can happen next: a call from the app, a frame that arrives, a timer that
    /// fires, a fault in the environment.
    type Choice: Clone + Eq + Hash + Debug + Send + Sync;

    /// What the rules read. Rules depend only on this type, so a component's rules can live
    /// apart from its model and be reused by a replay against the real system.
    type Snapshot: Debug;

    /// The states the search starts from.
    fn initial_states(&self) -> Vec<Self::State>;

    /// Pushes every choice that may happen in `state` onto `choices`. The vector is empty when
    /// the checker calls this method.
    ///
    /// Listing a choice that turns out to be impossible is fine: [`apply`](Model::apply) returns
    /// `None` for it.
    fn choices(&self, state: &Self::State, choices: &mut Vec<Self::Choice>);

    /// Returns the state after `choice` happens in `state`, or `None` when the choice cannot
    /// happen in that state.
    ///
    /// This function must be pure and deterministic: the same state and choice always give the
    /// same result. The checker rebuilds paths by calling it again, and it panics when a rebuilt
    /// path ends in a different state.
    fn apply(&self, state: &Self::State, choice: &Self::Choice) -> Option<Self::State>;

    /// Returns what the rules read in `state`.
    fn snapshot(&self, state: &Self::State) -> Self::Snapshot;

    /// Returns one fixed representative of every state that is the same as `state` up to a
    /// symmetry, for example with the two peers swapped. The checker counts two states as one
    /// when their canonical forms are equal.
    ///
    /// The rules must give the same result for every state with the same canonical form. The
    /// checker keeps the real states and uses the canonical form only to detect repeats, so the
    /// paths it reports are real executions that a replay can follow.
    ///
    /// The default returns the state as it is, which turns symmetry reduction off.
    fn canonical(&self, state: &Self::State) -> Self::State {
        state.clone()
    }

    /// Returns a short readable text for `choice`, used in reported paths and exported traces.
    /// The default is the choice's `Debug` output.
    fn describe(&self, choice: &Self::Choice) -> String {
        format!("{choice:?}")
    }
}
