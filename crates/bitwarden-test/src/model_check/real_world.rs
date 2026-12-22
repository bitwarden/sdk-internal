//! [`RealWorld`]: the real counterpart of each part of a [`World`](super::World), for replay.

use std::{any::TypeId, future::Future, marker::PhantomData};

use super::{
    Environment, Model, NoProjection, Path, RealSystem, ReplayError, replay,
    world::{AllEvents, EnvironmentChoice},
};

/// Replays paths of a [`World`](super::World) against a real system.
///
/// [`RealWorld`] implements this trait. A test can return `impl Replay<Projection>` from a
/// function, in the same way that it returns `impl Model<Projection = Projection>` for the world.
pub trait Replay<Projection> {
    /// Starts a new real system, and drives `path` through `model` and the real system at the same
    /// time. Compares their projections before the first step and after each step.
    fn replay<M>(&self, model: &M, path: &Path<M>) -> impl Future<Output = Result<(), ReplayError>>
    where
        M: Model<Projection = Projection>;

    /// Replays every path in `paths`, each one on a new real system. Stops at the first mismatch.
    fn replay_all<M>(
        &self,
        model: &M,
        paths: impl IntoIterator<Item = Path<M>>,
    ) -> impl Future<Output = Result<(), ReplayError>>
    where
        M: Model<Projection = Projection>;
}

/// The real system behind a [`World`](super::World): how to start it, the real counterpart of
/// each environment part, and how to read its projection.
///
/// The builder has the same shape as the world:
///
/// - [`new`](RealWorld::new) takes a function that starts the real system. The real system contains
///   the real components, driven through their real API, and the test doubles of the environment
///   parts.
/// - [`environment`](RealWorld::environment) adds the real counterpart of one environment part. It
///   is a function that makes a choice of the part happen in the real system. For a world from
///   [`World::single`](super::World::single), use [`handle_event`](RealWorld::handle_event).
/// - [`project_with`](RealWorld::project_with) sets the function that reads the projection of the
///   real system.
///
/// ```
/// # use bitwarden_test::model_check::{Finite, Paths, RealWorld, Replay, World};
/// #[derive(Clone, Debug, PartialEq, Eq, Hash)]
/// enum Light {
///     Off,
///     On,
/// }
///
/// #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
/// struct Press;
///
/// fn step(light: &Light, _press: &Press) -> Option<Light> {
///     Some(match light {
///         Light::Off => Light::On,
///         Light::On => Light::Off,
///     })
/// }
///
/// /// The real light: a switch that the user presses.
/// struct Switch {
///     on: bool,
/// }
///
/// let world = World::single(Light::Off, step).state_as_projection();
/// let real = RealWorld::new(async || Switch { on: false })
///     .handle_event(async |switch, _press: &Press| switch.on = !switch.on)
///     .project_with(async |switch| if switch.on { Light::On } else { Light::Off });
///
/// # futures::executor::block_on(async {
/// real.replay_all(&world, Paths::up_to_depth(&world, 4))
///     .await
///     .unwrap();
/// # });
/// ```
pub struct RealWorld<System, Start, Parts, Projection> {
    start: Start,
    parts: Parts,
    projection: Projection,
    system: PhantomData<fn() -> System>,
}

/// A [`RealWorld`] with one more counterpart: `apply` for the environment part `Part`.
type WithCounterpart<System, Start, Parts, Part, Apply, Projection> =
    RealWorld<System, Start, (Parts, Counterpart<Part, Apply>), Projection>;

impl<System, Start> RealWorld<System, Start, (), NoProjection>
where
    Start: AsyncFn() -> System,
{
    /// A real world with no counterparts. `start` starts a new real system in the state that
    /// matches the initial state of the world. Replay starts one real system for each path.
    pub fn new(start: Start) -> Self {
        Self {
            start,
            parts: (),
            projection: NoProjection,
            system: PhantomData,
        }
    }
}

impl<System, Start, Parts, Projection> RealWorld<System, Start, Parts, Projection> {
    /// Adds the real counterpart of the environment part `Part`. `apply` makes one choice of the
    /// part happen in the real system, and returns when the projection can see all of its effects.
    #[expect(
        clippy::type_complexity,
        reason = "the type of `apply` must stay in the signature, so that a test can write \
                  `environment::<Part>(..)` without the closure type"
    )]
    pub fn environment<Part: Environment>(
        self,
        apply: impl AsyncFn(&mut System, &Part::Choice),
    ) -> WithCounterpart<
        System,
        Start,
        Parts,
        Part,
        impl AsyncFn(&mut System, &Part::Choice),
        Projection,
    > {
        RealWorld {
            start: self.start,
            parts: (
                self.parts,
                Counterpart {
                    apply,
                    part: PhantomData,
                },
            ),
            projection: self.projection,
            system: PhantomData,
        }
    }

    /// Sets how the real system handles one event, for a world from
    /// [`World::single`](super::World::single). That world has no environment parts: every event
    /// can happen in every state. `apply` makes one event of the path happen in the real system.
    pub fn handle_event<Event>(
        self,
        apply: impl AsyncFn(&mut System, &Event),
    ) -> WithCounterpart<
        System,
        Start,
        Parts,
        AllEvents<Event>,
        impl AsyncFn(&mut System, &Event),
        Projection,
    >
    where
        AllEvents<Event>: Environment<Choice = Event>,
    {
        self.environment::<AllEvents<Event>>(apply)
    }

    /// Sets the function that reads the projection of the real system. It must return the same
    /// projection type as the world.
    pub fn project_with<New>(
        self,
        projection: impl AsyncFn(&mut System) -> New,
    ) -> RealWorld<System, Start, Parts, impl AsyncFn(&mut System) -> New> {
        RealWorld {
            start: self.start,
            parts: self.parts,
            projection,
            system: PhantomData,
        }
    }
}

/// The real counterpart of the environment part `Part`. See [`RealWorld::environment`].
pub struct Counterpart<Part, Apply> {
    apply: Apply,
    part: PhantomData<fn() -> Part>,
}

/// The real counterparts of a [`RealWorld`], as a list: `()` for no counterparts, and
/// `(earlier, last)` for a list with one more counterpart.
#[doc(hidden)]
pub trait Counterparts<System> {
    /// Makes `choice` happen with the counterpart of its part. Returns `false` when no
    /// counterpart belongs to the part.
    fn apply(
        &self,
        system: &mut System,
        choice: &EnvironmentChoice<'_>,
    ) -> impl Future<Output = bool>;
}

impl<System> Counterparts<System> for () {
    async fn apply(&self, _system: &mut System, _choice: &EnvironmentChoice<'_>) -> bool {
        false
    }
}

impl<System, Earlier, Part, Apply> Counterparts<System> for (Earlier, Counterpart<Part, Apply>)
where
    Earlier: Counterparts<System>,
    Part: Environment,
    Apply: AsyncFn(&mut System, &Part::Choice),
{
    async fn apply(&self, system: &mut System, choice: &EnvironmentChoice<'_>) -> bool {
        if choice.part != TypeId::of::<Part>() {
            return self.0.apply(system, choice).await;
        }
        let choice = choice
            .choice
            .downcast_ref::<Part::Choice>()
            .expect("a choice has the choice type of its environment part");
        (self.1.apply)(system, choice).await;
        true
    }
}

impl<System, Start, Parts, Project, Projection> Replay<Projection>
    for RealWorld<System, Start, Parts, Project>
where
    Start: AsyncFn() -> System,
    Parts: Counterparts<System>,
    Project: AsyncFn(&mut System) -> Projection,
    Projection: PartialEq,
{
    async fn replay<M>(&self, model: &M, path: &Path<M>) -> Result<(), ReplayError>
    where
        M: Model<Projection = Projection>,
    {
        let mut running = Running {
            world: self,
            model,
            system: (self.start)().await,
        };
        replay(model, &mut running, path).await
    }

    async fn replay_all<M>(
        &self,
        model: &M,
        paths: impl IntoIterator<Item = Path<M>>,
    ) -> Result<(), ReplayError>
    where
        M: Model<Projection = Projection>,
    {
        for path in paths {
            self.replay(model, &path).await?;
        }
        Ok(())
    }
}

/// One real system that a [`RealWorld`] started, for the replay of one path.
struct Running<'run, M, System, Start, Parts, Project> {
    world: &'run RealWorld<System, Start, Parts, Project>,
    model: &'run M,
    system: System,
}

impl<M, System, Start, Parts, Project> RealSystem<M>
    for Running<'_, M, System, Start, Parts, Project>
where
    M: Model,
    Parts: Counterparts<System>,
    Project: AsyncFn(&mut System) -> M::Projection,
{
    async fn apply(&mut self, choice: &M::Choice) {
        let Some(choice) = self.model.environment_choice(choice) else {
            panic!(
                "`RealWorld` replays only a `World`. For a model that you write by hand, \
                 implement `RealSystem` and call `replay_all`."
            );
        };
        if !self.world.parts.apply(&mut self.system, &choice).await {
            let part = choice.part_name;
            let short = part.rsplit("::").next().unwrap_or(part);
            panic!(
                "the real world has no counterpart for the environment part `{part}`. \
                 Add one with `.environment::<{short}>(..)`."
            );
        }
    }

    async fn project(&mut self) -> M::Projection {
        (self.world.projection)(&mut self.system).await
    }
}
