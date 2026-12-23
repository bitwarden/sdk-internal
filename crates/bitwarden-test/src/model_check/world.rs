//! A [`World`]: components and the environment parts around them, joined into one [`Model`].

use std::{
    any::{Any, TypeId},
    convert::Infallible,
    fmt::{self, Debug},
    hash::Hash,
    marker::PhantomData,
};

use super::{Finite, Model, real_world::short_type_name};

/// The name of a component in a [`World`].
pub type ComponentId = &'static str;

/// The production code under test: a plain state machine with one pure step function.
///
/// [`World::new`] makes a component from a function, so a test seldom implements this trait by
/// hand. Implement it when the step function needs configuration that is not part of the state,
/// and give it to [`World::of`].
pub trait Component: Sync {
    /// The state of one component.
    type State: Clone + Eq + Hash + Debug + Send + Sync;
    /// One input to the component, for example a call or a frame that arrives.
    type Input: Clone + Eq + Hash + Debug + Send + Sync;
    /// One output of the component, for example a frame to send or a timer to start.
    type Output: Clone + Eq + Hash + Debug + Send + Sync;

    /// The step function. Returns the next state and the outputs after `input` arrives in
    /// `state`. Must be pure and deterministic.
    ///
    /// A component takes every input that its callers pass, so the step function decides an
    /// outcome for each one. To ignore an input, return the same state and no outputs. To reject
    /// it, return an output that tells the caller.
    fn step(&self, state: &Self::State, input: &Self::Input) -> (Self::State, Vec<Self::Output>);
}

/// A part of the environment around the components, for example a network, timers, or the app.
///
/// An environment part has its own state. In each state, it gives its choices. A choice makes
/// inputs for components. The part also handles every output of every component, and keeps the
/// outputs it cares about. For example, a network keeps the frames that components send.
///
/// A [`Component`] handles inputs, and an environment part handles outputs.
///
/// The state must be plain data, like the state of a component.
pub trait Environment: Sync + 'static {
    /// The input type of the components.
    type Input;
    /// The output type of the components.
    type Output;
    /// The state of the part.
    type State: Clone + Eq + Hash + Debug + Send + Sync + 'static;
    /// One thing the part can do next.
    type Choice: Clone + Eq + Hash + Debug + Send + Sync + 'static;

    /// The state at the start.
    fn initial_state(&self) -> Self::State;

    /// Returns every choice that can happen in `state`.
    fn choices(&self, state: &Self::State) -> Vec<Self::Choice>;

    /// Makes `choice` happen. Returns the inputs for the components, each with the name of the
    /// component that gets it. Returns `None` when the choice cannot happen in `state`. The world
    /// then ignores the changes to `state`.
    fn apply(
        &self,
        state: &mut Self::State,
        choice: &Self::Choice,
    ) -> Option<Vec<(ComponentId, Self::Input)>>;

    /// Handles `output` from the component `from`. The default ignores every output.
    fn handle_output(&self, state: &mut Self::State, from: ComponentId, output: &Self::Output) {
        let _ = (state, from, output);
    }

    /// Returns a short readable text for `choice`. Reported paths use this text. The default is
    /// the `Debug` output of the choice.
    fn describe(&self, choice: &Self::Choice) -> String {
        format!("{choice:?}")
    }

    /// What kind of part this is. Replay names it when the real world has no counterpart for it.
    #[doc(hidden)]
    fn kind() -> PartKind
    where
        Self: Sized,
    {
        PartKind::Environment {
            type_name: std::any::type_name::<Self>(),
        }
    }
}

/// What kind of environment part a choice belongs to. Replay names it when the real world has no
/// counterpart for it.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartKind {
    /// The hidden part of a world from [`World::single`]. Its counterpart is
    /// [`RealWorld::handle_input`](super::RealWorld::handle_input).
    AllInputs,
    /// An environment part that the test added. Its counterpart is
    /// [`RealWorld::environment`](super::RealWorld::environment).
    Environment {
        /// The full type name of the part.
        type_name: &'static str,
    },
}

/// A [`Component`] made from a step function, the function that [`World::new`] takes.
#[doc(hidden)]
pub struct StepFn<Step, State, Input, Output> {
    step: Step,
    types: PhantomData<fn(State, Input, Output)>,
}

impl<Step, State, Input, Output> Component for StepFn<Step, State, Input, Output>
where
    Step: Fn(&State, &Input) -> (State, Vec<Output>) + Sync,
    State: Clone + Eq + Hash + Debug + Send + Sync,
    Input: Clone + Eq + Hash + Debug + Send + Sync,
    Output: Clone + Eq + Hash + Debug + Send + Sync,
{
    type State = State;
    type Input = Input;
    type Output = Output;

    fn step(&self, state: &State, input: &Input) -> (State, Vec<Output>) {
        (self.step)(state, input)
    }
}

/// A [`Component`] made from a step function that has no outputs, the function that
/// [`World::single`] takes.
#[doc(hidden)]
pub struct StepFnWithoutOutputs<Step, State, Input> {
    step: Step,
    types: PhantomData<fn(State, Input)>,
}

impl<Step, State, Input> Component for StepFnWithoutOutputs<Step, State, Input>
where
    Step: Fn(&State, &Input) -> State + Sync,
    State: Clone + Eq + Hash + Debug + Send + Sync,
    Input: Clone + Eq + Hash + Debug + Send + Sync,
{
    type State = State;
    type Input = Input;
    type Output = Infallible;

    fn step(&self, state: &State, input: &Input) -> (State, Vec<Infallible>) {
        ((self.step)(state, input), Vec::new())
    }
}

/// The environment of [`World::single`]: every input can arrive at the one component in every
/// state. It is public because it is part of the type of a world from [`World::single`], so it
/// can show in compiler errors.
#[doc(hidden)]
pub struct AllInputs<Input>(PhantomData<fn() -> Input>);

/// The name of the component in [`World::single`].
const SINGLE: ComponentId = "component";

/// The environment parts of a world from [`World::single`].
type SingleParts<Input> = ((), AllInputs<Input>);

impl<Input> Environment for AllInputs<Input>
where
    Input: Finite + Clone + Eq + Hash + Debug + Send + Sync + 'static,
{
    type Input = Input;
    type Output = Infallible;
    type State = ();
    type Choice = Input;

    fn initial_state(&self) {}

    fn choices(&self, _state: &()) -> Vec<Input> {
        Input::all()
    }

    fn apply(&self, _state: &mut (), input: &Input) -> Option<Vec<(ComponentId, Input)>> {
        Some(vec![(SINGLE, input.clone())])
    }

    fn kind() -> PartKind {
        PartKind::AllInputs
    }
}

/// The environment parts of a world, as a list: `()` for no parts, and `(earlier, last)` for a
/// list with one more part. [`World::environment`] builds the list.
#[doc(hidden)]
pub trait EnvironmentList<Input, Output>: Sync {
    type State: Clone + Eq + Hash + Debug + Send + Sync;
    type Choice: Clone + Eq + Hash + Debug + Send + Sync;

    fn initial_state(&self) -> Self::State;
    fn choices(&self, state: &Self::State, choices: &mut Vec<Self::Choice>);
    fn apply(
        &self,
        state: &mut Self::State,
        choice: &Self::Choice,
    ) -> Option<Vec<(ComponentId, Input)>>;
    fn handle_output(&self, state: &mut Self::State, from: ComponentId, output: &Output);
    fn describe(&self, choice: &Self::Choice) -> String;
    fn environment_choice<'choice>(
        &self,
        choice: &'choice Self::Choice,
    ) -> EnvironmentChoice<'choice>;
    /// Adds the state of each part, with the type of the part, to `parts`.
    fn parts<'state>(&self, state: &'state Self::State, parts: &mut Vec<(TypeId, &'state dyn Any)>);
    /// True when the list has a part of the type `part`.
    fn has_part(&self, part: TypeId) -> bool;
}

/// A choice of a [`World`], with the environment part that it belongs to. Replay uses it to find
/// the real counterpart of the part.
#[doc(hidden)]
pub struct EnvironmentChoice<'choice> {
    pub(super) part: TypeId,
    pub(super) kind: PartKind,
    pub(super) choice: &'choice dyn Any,
}

/// The choice of a world with no environment parts. No value of this type exists.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum NoChoice {}

impl<Input, Output> EnvironmentList<Input, Output> for () {
    type State = ();
    type Choice = NoChoice;

    fn initial_state(&self) {}

    fn choices(&self, _state: &(), _choices: &mut Vec<NoChoice>) {}

    fn apply(&self, _state: &mut (), choice: &NoChoice) -> Option<Vec<(ComponentId, Input)>> {
        match *choice {}
    }

    fn handle_output(&self, _state: &mut (), _from: ComponentId, _output: &Output) {}

    fn describe(&self, choice: &NoChoice) -> String {
        match *choice {}
    }

    fn environment_choice<'choice>(&self, choice: &'choice NoChoice) -> EnvironmentChoice<'choice> {
        match *choice {}
    }

    fn parts<'state>(&self, _state: &'state (), _parts: &mut Vec<(TypeId, &'state dyn Any)>) {}

    fn has_part(&self, _part: TypeId) -> bool {
        false
    }
}

/// The choice of a world with environment parts: a choice of the last part, or of a part before
/// it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum PartChoice<Earlier, Last> {
    /// A choice of a part before the last part.
    Earlier(Earlier),
    /// A choice of the last part.
    Last(Last),
}

/// Prints the choice of the part, without the wrapper.
impl<Earlier: Debug, Last: Debug> Debug for PartChoice<Earlier, Last> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PartChoice::Earlier(choice) => choice.fmt(formatter),
            PartChoice::Last(choice) => choice.fmt(formatter),
        }
    }
}

impl<Input, Output, Earlier, Last> EnvironmentList<Input, Output> for (Earlier, Last)
where
    Earlier: EnvironmentList<Input, Output>,
    Last: Environment<Input = Input, Output = Output>,
{
    type State = (Earlier::State, Last::State);
    type Choice = PartChoice<Earlier::Choice, Last::Choice>;

    fn initial_state(&self) -> Self::State {
        (self.0.initial_state(), self.1.initial_state())
    }

    fn choices(&self, state: &Self::State, choices: &mut Vec<Self::Choice>) {
        let mut earlier = Vec::new();
        self.0.choices(&state.0, &mut earlier);
        choices.extend(earlier.into_iter().map(PartChoice::Earlier));
        choices.extend(self.1.choices(&state.1).into_iter().map(PartChoice::Last));
    }

    fn apply(
        &self,
        state: &mut Self::State,
        choice: &Self::Choice,
    ) -> Option<Vec<(ComponentId, Input)>> {
        match choice {
            PartChoice::Earlier(choice) => self.0.apply(&mut state.0, choice),
            PartChoice::Last(choice) => self.1.apply(&mut state.1, choice),
        }
    }

    fn handle_output(&self, state: &mut Self::State, from: ComponentId, output: &Output) {
        self.0.handle_output(&mut state.0, from, output);
        self.1.handle_output(&mut state.1, from, output);
    }

    fn describe(&self, choice: &Self::Choice) -> String {
        match choice {
            PartChoice::Earlier(choice) => self.0.describe(choice),
            PartChoice::Last(choice) => self.1.describe(choice),
        }
    }

    fn environment_choice<'choice>(
        &self,
        choice: &'choice Self::Choice,
    ) -> EnvironmentChoice<'choice> {
        match choice {
            PartChoice::Earlier(choice) => self.0.environment_choice(choice),
            PartChoice::Last(choice) => EnvironmentChoice {
                part: TypeId::of::<Last>(),
                kind: Last::kind(),
                choice,
            },
        }
    }

    fn parts<'state>(
        &self,
        state: &'state Self::State,
        parts: &mut Vec<(TypeId, &'state dyn Any)>,
    ) {
        self.0.parts(&state.0, parts);
        parts.push((TypeId::of::<Last>(), &state.1));
    }

    fn has_part(&self, part: TypeId) -> bool {
        part == TypeId::of::<Last>() || self.0.has_part(part)
    }
}

/// The state of a [`World`]: the state of each component, in the order they were added, and the
/// state of each environment part.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WorldState<Components, Environments> {
    components: Vec<Components>,
    environments: Environments,
}

/// What the projection function of a [`World`] reads: the state of each component and of each
/// environment part.
pub struct WorldView<'world, State> {
    ids: &'world [ComponentId],
    components: &'world [State],
    parts: Vec<(TypeId, &'world dyn Any)>,
}

impl<'world, State> WorldView<'world, State> {
    /// The state of the component `id`.
    ///
    /// # Panics
    ///
    /// Panics when the world has no component `id`.
    pub fn component(&self, id: ComponentId) -> &'world State {
        let index = index_of(self.ids, id);
        &self.components[index]
    }

    /// The state of the one component of the world.
    ///
    /// # Panics
    ///
    /// Panics when the world does not have exactly one component.
    pub fn only(&self) -> &'world State {
        match self.components {
            [state] => state,
            _ => panic!(
                "`WorldView::only` needs a world with one component, and this world has {}",
                self.components.len()
            ),
        }
    }

    /// Every component, with its name, in the order they were added.
    pub fn components(&self) -> impl Iterator<Item = (ComponentId, &'world State)> {
        self.ids.iter().copied().zip(self.components.iter())
    }

    /// The state of the environment part of type `Part`.
    ///
    /// # Panics
    ///
    /// Panics when the world has no environment part of type `Part`.
    pub fn environment<Part: Environment>(&self) -> &'world Part::State {
        self.parts
            .iter()
            .find(|(type_id, _)| *type_id == TypeId::of::<Part>())
            .and_then(|(_, state)| state.downcast_ref())
            .unwrap_or_else(|| {
                panic!(
                    "the world has no environment part of type `{}`",
                    std::any::type_name::<Part>()
                )
            })
    }
}

/// The message when a world or a real world gets a second environment part of the type `Part`.
pub(super) fn duplicate_part_message<Part>() -> String {
    format!(
        "the world already has an environment part of type `{}`. A world can have one part of \
         each type.",
        short_type_name(std::any::type_name::<Part>())
    )
}

fn index_of(ids: &[ComponentId], id: ComponentId) -> usize {
    ids.iter()
        .position(|known| *known == id)
        .unwrap_or_else(|| panic!("the world has no component named `{id}`"))
}

type ProjectionFn<State, Projection> =
    Box<dyn Fn(&WorldView<'_, State>) -> Projection + Send + Sync>;

/// How a [`World`] makes the projection for the rules from the state of the world.
///
/// A world is a [`Model`] only when it has a projector. [`World::project_with`] sets
/// [`ProjectWith`], and [`World::state_as_projection`] sets [`StateAsProjection`]. A new world has
/// [`NoProjection`], which is not a projector.
///
/// `Environments` is the type of the environment parts of the world. [`StateAsProjection`] uses
/// it to accept only a world from [`World::single`].
#[diagnostic::on_unimplemented(
    message = "the world has no projection",
    label = "this world needs a projection",
    note = "call `.project_with(f)` on the world, or `.state_as_projection()` on a world from \
            `World::single`"
)]
pub trait Projector<State, Environments>: Send + Sync {
    /// The data that the rules read.
    type Projection: Debug;

    /// Makes the projection from the state of the world.
    fn project(&self, world: &WorldView<'_, State>) -> Self::Projection;
}

/// The projector of a new [`World`]. It is not a [`Projector`], so the world is not a [`Model`]
/// yet.
pub struct NoProjection;

/// The projector that [`World::project_with`] sets: a function of the state of the world.
pub struct ProjectWith<State, Projection>(ProjectionFn<State, Projection>);

impl<State, Environments, Projection: Debug> Projector<State, Environments>
    for ProjectWith<State, Projection>
{
    type Projection = Projection;

    fn project(&self, world: &WorldView<'_, State>) -> Projection {
        (self.0)(world)
    }
}

/// The projector that [`World::state_as_projection`] sets: the projection is the state of the
/// one component.
pub struct StateAsProjection;

impl<State, Input> Projector<State, SingleParts<Input>> for StateAsProjection
where
    State: Clone + Debug,
{
    type Projection = State;

    fn project(&self, world: &WorldView<'_, State>) -> State {
        world.only().clone()
    }
}

/// What the choice projection function of a [`World`] reads: the choice of one step, with the
/// environment part that it belongs to.
pub struct ChoiceView<'world> {
    choice: EnvironmentChoice<'world>,
    has_part: &'world dyn Fn(TypeId) -> bool,
}

impl<'world> ChoiceView<'world> {
    /// The choice, when it belongs to the environment part of type `Part`. `None` when it belongs
    /// to another part.
    ///
    /// # Panics
    ///
    /// Panics when the world has no environment part of type `Part`.
    pub fn environment<Part: Environment>(&self) -> Option<&'world Part::Choice> {
        assert!(
            (self.has_part)(TypeId::of::<Part>()),
            "the world has no environment part of type `{}`",
            std::any::type_name::<Part>()
        );
        if self.choice.part == TypeId::of::<Part>() {
            self.choice.choice.downcast_ref()
        } else {
            None
        }
    }
}

/// How a [`World`] makes the choice projection for the step rules from the choice of a step.
///
/// [`World::single`] sets [`InputAsChoiceProjection`], and [`World::project_choice_with`] sets
/// [`ProjectChoiceWith`]. Every other world has [`NoChoiceProjection`].
#[diagnostic::on_unimplemented(
    message = "the world has no choice projection for its environment parts",
    label = "this world needs a choice projection",
    note = "call `.project_choice_with(f)` on the world"
)]
pub trait ChoiceProjector<Input, Output, Environments>: Send + Sync
where
    Environments: EnvironmentList<Input, Output>,
{
    /// The data that the step rules read about the choice of a step.
    type ChoiceProjection;

    /// Makes the choice projection from the choice of a step.
    fn project_choice(
        &self,
        environments: &Environments,
        choice: &Environments::Choice,
    ) -> Self::ChoiceProjection;
}

/// The choice projector of a world without [`World::project_choice_with`]: the choice projection
/// is `()`. So the world takes only rules that do not read the choice projection.
pub struct NoChoiceProjection;

impl<Input, Output, Environments> ChoiceProjector<Input, Output, Environments>
    for NoChoiceProjection
where
    Environments: EnvironmentList<Input, Output>,
{
    type ChoiceProjection = ();

    fn project_choice(&self, _environments: &Environments, _choice: &Environments::Choice) {}
}

/// The choice projector of a world from [`World::single`]: the choice projection is the input
/// that the component gets.
pub struct InputAsChoiceProjection;

impl<Input> ChoiceProjector<Input, Infallible, SingleParts<Input>> for InputAsChoiceProjection
where
    Input: Finite + Clone + Eq + Hash + Debug + Send + Sync + 'static,
{
    type ChoiceProjection = Input;

    fn project_choice(
        &self,
        _environments: &SingleParts<Input>,
        choice: &PartChoice<NoChoice, Input>,
    ) -> Input {
        match choice {
            PartChoice::Earlier(no_choice) => match *no_choice {},
            PartChoice::Last(input) => input.clone(),
        }
    }
}

type ChoiceProjectionFn<ChoiceProjection> =
    Box<dyn Fn(&ChoiceView<'_>) -> ChoiceProjection + Send + Sync>;

/// The choice projector that [`World::project_choice_with`] sets: a function of the choice.
pub struct ProjectChoiceWith<ChoiceProjection>(ChoiceProjectionFn<ChoiceProjection>);

impl<Input, Output, Environments, ChoiceProjection> ChoiceProjector<Input, Output, Environments>
    for ProjectChoiceWith<ChoiceProjection>
where
    Environments: EnvironmentList<Input, Output>,
{
    type ChoiceProjection = ChoiceProjection;

    fn project_choice(
        &self,
        environments: &Environments,
        choice: &Environments::Choice,
    ) -> ChoiceProjection {
        let has_part = |part| environments.has_part(part);
        (self.0)(&ChoiceView {
            choice: environments.environment_choice(choice),
            has_part: &has_part,
        })
    }
}

/// Components and the environment parts around them. The checker explores a world like any other
/// [`Model`].
///
/// ```
/// # use bitwarden_test::model_check::{Checker, Finite, World};
/// #[derive(Clone, Debug, PartialEq, Eq, Hash)]
/// enum Light {
///     Off,
///     On,
/// }
///
/// #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
/// struct Press;
///
/// fn toggle(light: &Light, _press: &Press) -> Light {
///     match light {
///         Light::Off => Light::On,
///         Light::On => Light::Off,
///     }
/// }
///
/// let world = World::single(Light::Off, toggle).state_as_projection();
/// let report = Checker::new(world).run();
/// assert_eq!(report.states, 2);
/// ```
///
/// In each state, the choices of the world are the choices of all environment parts. When a
/// choice happens:
///
/// 1. The environment part applies the choice, and gives inputs for components.
/// 2. Each component handles its inputs, in order, and gives outputs.
/// 3. Every environment part handles every output, in the order the parts were added.
///
/// Only the environment parts decide what can happen: a choice can happen when its part lists it
/// and its part can apply it. A component takes every input that it gets.
///
/// The checker can explore a world only after the world has a projection. Call
/// [`project_with`](World::project_with), or [`state_as_projection`](World::state_as_projection)
/// for a world from [`World::single`]. A world without a projection is not a [`Model`].
///
/// A step rule can also read the choice of a step, through the choice projection of the world. In
/// a world from [`World::single`], the choice projection is the input of the component. In other
/// worlds, call [`project_choice_with`](World::project_choice_with). Without it, the choice
/// projection is `()`, and a rule set that reads another choice projection type does not compile
/// with the world.
///
/// The type of a world lists its component, its environment parts, its projector, and its choice
/// projector. It can show in a compiler error. You never write this type: return
/// `impl Model<Projection = ..., ChoiceProjection = ...>`.
pub struct World<Components: Component, Environments, Projector, ChoiceProjector> {
    component: Components,
    ids: Vec<ComponentId>,
    initial: Vec<Components::State>,
    environments: Environments,
    projector: Projector,
    choice_projector: ChoiceProjector,
}

impl<Step, State, Input, Output>
    World<StepFn<Step, State, Input, Output>, (), NoProjection, NoChoiceProjection>
where
    Step: Fn(&State, &Input) -> (State, Vec<Output>) + Sync,
    State: Clone + Eq + Hash + Debug + Send + Sync,
    Input: Clone + Eq + Hash + Debug + Send + Sync,
    Output: Clone + Eq + Hash + Debug + Send + Sync,
{
    /// A world with no components and no environment parts. Every component that you add uses
    /// `step` as its step function.
    pub fn new(step: Step) -> Self {
        Self::of(StepFn {
            step,
            types: PhantomData,
        })
    }
}

impl<Step, State, Input, ChoiceProjector>
    World<
        StepFnWithoutOutputs<Step, State, Input>,
        SingleParts<Input>,
        NoProjection,
        ChoiceProjector,
    >
where
    Step: Fn(&State, &Input) -> State + Sync,
    State: Clone + Eq + Hash + Debug + Send + Sync,
    Input: Finite + Clone + Eq + Hash + Debug + Send + Sync + 'static,
{
    /// Uses the state of the one component as the projection. Then the rules read the state type
    /// of the component.
    ///
    /// Use it when the state of the component is exactly what the spec talks about. Otherwise,
    /// use [`project_with`](World::project_with), so that the rules do not depend on the
    /// internals of the component.
    ///
    /// # Panics
    ///
    /// Panics when the world does not have exactly one component.
    pub fn state_as_projection(
        self,
    ) -> World<
        StepFnWithoutOutputs<Step, State, Input>,
        SingleParts<Input>,
        StateAsProjection,
        ChoiceProjector,
    > {
        assert!(
            self.ids.len() == 1,
            "`state_as_projection` needs a world with one component, and this world has {}",
            self.ids.len()
        );
        World {
            component: self.component,
            ids: self.ids,
            initial: self.initial,
            environments: self.environments,
            projector: StateAsProjection,
            choice_projector: self.choice_projector,
        }
    }
}

impl<Step, State, Input>
    World<
        StepFnWithoutOutputs<Step, State, Input>,
        SingleParts<Input>,
        NoProjection,
        InputAsChoiceProjection,
    >
where
    Step: Fn(&State, &Input) -> State + Sync,
    State: Clone + Eq + Hash + Debug + Send + Sync,
    Input: Finite + Clone + Eq + Hash + Debug + Send + Sync + 'static,
{
    /// A world with one component that starts in `initial`, and no other environment. Every
    /// input can arrive in every state, so the input type must be [`Finite`]. `step` returns the
    /// next state. To ignore an input, it returns the same state.
    ///
    /// The choice projection is the input that the component gets in the step. So a step rule
    /// reads the input type of the component.
    ///
    /// Before the checker can explore the world, call
    /// [`state_as_projection`](World::state_as_projection) or
    /// [`project_with`](World::project_with).
    pub fn single(initial: State, step: Step) -> Self {
        let world = World::of(StepFnWithoutOutputs {
            step,
            types: PhantomData,
        })
        .component(SINGLE, initial)
        .environment(AllInputs(PhantomData));
        World {
            component: world.component,
            ids: world.ids,
            initial: world.initial,
            environments: world.environments,
            projector: world.projector,
            choice_projector: InputAsChoiceProjection,
        }
    }
}

impl<Components: Component> World<Components, (), NoProjection, NoChoiceProjection> {
    /// A world with no components and no environment parts, for a [`Component`] that you
    /// implement by hand.
    pub fn of(component: Components) -> Self {
        Self {
            component,
            ids: Vec::new(),
            initial: Vec::new(),
            environments: (),
            projector: NoProjection,
            choice_projector: NoChoiceProjection,
        }
    }
}

impl<Components: Component, Environments, Projector, ChoiceProjector>
    World<Components, Environments, Projector, ChoiceProjector>
{
    /// Adds a component named `id` that starts in `initial`.
    ///
    /// # Panics
    ///
    /// Panics when the world already has a component named `id`.
    pub fn component(mut self, id: ComponentId, initial: Components::State) -> Self {
        assert!(
            !self.ids.contains(&id),
            "the world already has a component named `{id}`"
        );
        self.ids.push(id);
        self.initial.push(initial);
        self
    }

    /// Adds an environment part.
    ///
    /// A world has one part of each type. The projection function and replay find a part by its
    /// type, so they cannot tell two parts of the same type apart.
    ///
    /// # Panics
    ///
    /// Panics when the world already has an environment part of the type `Last`.
    pub fn environment<Last>(
        self,
        part: Last,
    ) -> World<Components, (Environments, Last), Projector, ChoiceProjector>
    where
        Environments: EnvironmentList<Components::Input, Components::Output>,
        Last: Environment<Input = Components::Input, Output = Components::Output>,
    {
        assert!(
            !self.environments.has_part(TypeId::of::<Last>()),
            "{}",
            duplicate_part_message::<Last>()
        );
        World {
            component: self.component,
            ids: self.ids,
            initial: self.initial,
            environments: (self.environments, part),
            projector: self.projector,
            choice_projector: self.choice_projector,
        }
    }

    /// Sets the function that makes the projection for the rules. The function gets a
    /// [`WorldView`], and keeps the data that the spec cares about.
    pub fn project_with<New>(
        self,
        projection: impl Fn(&WorldView<'_, Components::State>) -> New + Send + Sync + 'static,
    ) -> World<Components, Environments, ProjectWith<Components::State, New>, ChoiceProjector> {
        World {
            component: self.component,
            ids: self.ids,
            initial: self.initial,
            environments: self.environments,
            projector: ProjectWith(Box::new(projection)),
            choice_projector: self.choice_projector,
        }
    }

    /// Sets the function that makes the choice projection: the data that a step rule reads about
    /// the choice of a step. The function gets a [`ChoiceView`], which gives the choice of each
    /// environment part by the type of the part.
    pub fn project_choice_with<New>(
        self,
        projection: impl Fn(&ChoiceView<'_>) -> New + Send + Sync + 'static,
    ) -> World<Components, Environments, Projector, ProjectChoiceWith<New>> {
        World {
            component: self.component,
            ids: self.ids,
            initial: self.initial,
            environments: self.environments,
            projector: self.projector,
            choice_projector: ProjectChoiceWith(Box::new(projection)),
        }
    }
}

impl<Components, Environments, Projector, ChoiceProjector> Model
    for World<Components, Environments, Projector, ChoiceProjector>
where
    Components: Component,
    Environments: EnvironmentList<Components::Input, Components::Output>,
    Projector: self::Projector<Components::State, Environments>,
    ChoiceProjector: self::ChoiceProjector<Components::Input, Components::Output, Environments>,
{
    type State = WorldState<Components::State, Environments::State>;
    type Choice = Environments::Choice;
    type Projection = Projector::Projection;
    type ChoiceProjection = ChoiceProjector::ChoiceProjection;

    fn initial_states(&self) -> Vec<Self::State> {
        vec![WorldState {
            components: self.initial.clone(),
            environments: self.environments.initial_state(),
        }]
    }

    fn choices(&self, state: &Self::State) -> Vec<Self::Choice> {
        let mut choices = Vec::new();
        self.environments.choices(&state.environments, &mut choices);
        choices
    }

    fn apply(&self, state: &Self::State, choice: &Self::Choice) -> Option<Self::State> {
        let mut next = state.clone();
        let inputs = self.environments.apply(&mut next.environments, choice)?;
        for (id, input) in inputs {
            let index = index_of(&self.ids, id);
            let (component, outputs) = self.component.step(&next.components[index], &input);
            next.components[index] = component;
            for output in &outputs {
                self.environments
                    .handle_output(&mut next.environments, id, output);
            }
        }
        Some(next)
    }

    fn project(&self, state: &Self::State) -> Self::Projection {
        let mut parts = Vec::new();
        self.environments.parts(&state.environments, &mut parts);
        self.projector.project(&WorldView {
            ids: &self.ids,
            components: &state.components,
            parts,
        })
    }

    fn project_choice(&self, choice: &Self::Choice) -> Self::ChoiceProjection {
        self.choice_projector
            .project_choice(&self.environments, choice)
    }

    fn describe(&self, choice: &Self::Choice) -> String {
        self.environments.describe(choice)
    }

    fn environment_choice<'choice>(
        &self,
        choice: &'choice Self::Choice,
    ) -> Option<EnvironmentChoice<'choice>> {
        Some(self.environments.environment_choice(choice))
    }
}
