use std::{fmt::Debug, hash::Hash};

use super::world::EnvironmentChoice;

/// Anything that the checker can explore: the components and their environment.
///
/// The checker starts from [`initial_states`](Model::initial_states). In each state, it gets the
/// [`choices`](Model::choices) and calls [`apply`](Model::apply) to get the next state.
///
/// Most tests build a [`World`](super::World), which implements this trait. Implement it by hand
/// only in the cases that "A world or a model written by hand" in the module docs lists, for
/// example components of different types. Then [`apply`](Model::apply) calls the step function of
/// the real component.
///
/// The checker calls [`choices`](Model::choices), [`apply`](Model::apply), and
/// [`project`](Model::project) on many threads at the same time, so the model must be `Sync`.
pub trait Model: Sync {
    /// The complete state of the component and its environment. Two states that are equal must
    /// give the same results for all later choices.
    type State: Clone + Eq + Hash + Debug + Send + Sync;

    /// One thing that can happen next. For example: a call from the app, a frame that arrives, a
    /// timer that fires, or a fault in the environment.
    type Choice: Clone + Eq + Hash + Debug + Send + Sync;

    /// The data that the rules read. Rules depend only on this type. So the rules of a component
    /// can be in a different place from its model, and a replay against the real system can use
    /// them too.
    type Projection: Debug;

    /// The data that a step rule reads about the choice of a step, for example the input that a
    /// component gets. A step rule reads it when the rule is about what caused the step, and not
    /// only about the states before and after it. When no step rule reads it, use `()`.
    type ChoiceProjection;

    /// The states the search starts from.
    fn initial_states(&self) -> Vec<Self::State>;

    /// Returns every choice that can happen in `state`.
    ///
    /// The list can contain a choice that is not possible in `state`. [`apply`](Model::apply)
    /// returns `None` for that choice.
    fn choices(&self, state: &Self::State) -> Vec<Self::Choice>;

    /// Returns the state after `choice` happens in `state`, or `None` when the choice cannot
    /// happen in that state.
    ///
    /// This function must be pure and deterministic: the same state and choice always give the
    /// same result. The checker calls this function again to rebuild a path. It panics when the
    /// rebuilt path ends in a different state.
    fn apply(&self, state: &Self::State, choice: &Self::Choice) -> Option<Self::State>;

    /// Returns the data that the rules read in `state`.
    fn project(&self, state: &Self::State) -> Self::Projection;

    /// Returns the data that a step rule reads about `choice`. When the choice projection is
    /// `()`, return nothing: `fn project_choice(&self, _choice: &Self::Choice) {}`.
    fn project_choice(&self, choice: &Self::Choice) -> Self::ChoiceProjection;

    /// Returns the canonical form of `state`: one fixed representative of all states that are
    /// the same as `state` up to a symmetry, for example with the two peers swapped. The checker
    /// counts two states as one when their canonical forms are equal.
    ///
    /// The rules must give the same result for all states with the same canonical form. The
    /// checker keeps the real states and uses the canonical form only to find repeats. So the
    /// paths that it reports are real executions that a replay can follow.
    ///
    /// The default returns the state as it is. This turns symmetry reduction off.
    fn canonical(&self, state: &Self::State) -> Self::State {
        state.clone()
    }

    /// Returns a short readable text for `choice`. Reported paths and exported traces use this
    /// text. The default is the `Debug` output of the choice.
    fn describe(&self, choice: &Self::Choice) -> String {
        format!("{choice:?}")
    }

    /// The environment part that `choice` belongs to. Only a [`World`](super::World) has
    /// environment parts. [`RealWorld`](super::RealWorld) uses this to find the real counterpart
    /// of the part.
    #[doc(hidden)]
    fn environment_choice<'choice>(
        &self,
        choice: &'choice Self::Choice,
    ) -> Option<EnvironmentChoice<'choice>> {
        let _ = choice;
        None
    }
}
