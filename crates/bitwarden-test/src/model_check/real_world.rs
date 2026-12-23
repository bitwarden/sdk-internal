//! [`RealWorld`]: the real system behind a [`World`](super::World), for replay.

use std::{any::TypeId, future::Future, marker::PhantomData};

use super::{
    Environment, Mismatch, Model, NoProjection, Path, System,
    replay::{RunningSystem, replay_path},
    world::{AllInputs, EnvironmentChoice, PartKind},
};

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
///   [`World::single`](super::World::single), use [`handle_input`](RealWorld::handle_input).
/// - [`project_with`](RealWorld::project_with) sets the function that reads the projection of the
///   real system.
///
/// ```
/// # use bitwarden_test::model_check::{Finite, RealWorld, Replayer, World};
/// #[derive(Clone, Debug, PartialEq, Eq, Hash)]
/// enum Light {
///     Off,
///     On,
/// }
///
/// #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
/// struct Press;
///
/// fn toggle(light: &Light, _press: &Press) -> Option<Light> {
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
/// let world = World::single(Light::Off, toggle).state_as_projection();
/// let real = RealWorld::new(async || Switch { on: false })
///     .handle_input(async |switch, _press: &Press| switch.on = !switch.on)
///     .project_with(async |switch| if switch.on { Light::On } else { Light::Off });
///
/// # futures::executor::block_on(async {
/// Replayer::new(world, real)
///     .max_depth(4)
///     .run()
///     .await
///     .assert_all_match();
/// # });
/// ```
pub struct RealWorld<Real, Start, Parts, Projection> {
    start: Start,
    parts: Parts,
    projection: Projection,
    system: PhantomData<fn() -> Real>,
}

/// A [`RealWorld`] with one more counterpart: `apply` for the environment part `Part`.
type WithCounterpart<Real, Start, Parts, Part, Apply, Projection> =
    RealWorld<Real, Start, (Parts, Counterpart<Part, Apply>), Projection>;

impl<Real, Start> RealWorld<Real, Start, (), NoProjection>
where
    Start: AsyncFn() -> Real,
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

impl<Real, Start, Parts, Projection> RealWorld<Real, Start, Parts, Projection> {
    /// Adds the real counterpart of the environment part `Part`. `apply` makes one choice of the
    /// part happen in the real system, and returns when the projection can see all of its effects.
    ///
    /// A real world has one counterpart for each part type, like the world has one part of each
    /// type. Replay finds the counterpart of a choice by the type of its part.
    ///
    /// # Panics
    ///
    /// Panics when the real world already has a counterpart for the part type `Part`.
    #[expect(
        clippy::type_complexity,
        reason = "the type of `apply` must stay in the signature, so that a test can write \
                  `environment::<Part>(..)` without the closure type"
    )]
    pub fn environment<Part: Environment>(
        self,
        apply: impl AsyncFn(&mut Real, &Part::Choice),
    ) -> WithCounterpart<Real, Start, Parts, Part, impl AsyncFn(&mut Real, &Part::Choice), Projection>
    where
        Parts: Counterparts<Real>,
    {
        assert!(
            !self.parts.has_part(TypeId::of::<Part>()),
            "the real world already has a counterpart for the environment part `{}`. A real world \
             can have one counterpart for each part type.",
            short_type_name(std::any::type_name::<Part>())
        );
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

    /// Sets how the real system takes one input, for a world from
    /// [`World::single`](super::World::single). Every input can arrive in every state of that
    /// world. `apply` gives one input of the path to the real system.
    pub fn handle_input<Input>(
        self,
        apply: impl AsyncFn(&mut Real, &Input),
    ) -> WithCounterpart<
        Real,
        Start,
        Parts,
        AllInputs<Input>,
        impl AsyncFn(&mut Real, &Input),
        Projection,
    >
    where
        Parts: Counterparts<Real>,
        AllInputs<Input>: Environment<Choice = Input>,
    {
        self.environment::<AllInputs<Input>>(apply)
    }

    /// Sets the function that reads the projection of the real system. It must return the same
    /// projection type as the world.
    pub fn project_with<New>(
        self,
        projection: impl AsyncFn(&mut Real) -> New,
    ) -> RealWorld<Real, Start, Parts, impl AsyncFn(&mut Real) -> New> {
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
pub trait Counterparts<Real> {
    /// Makes `choice` happen with the counterpart of its part. Returns `false` when no
    /// counterpart belongs to the part.
    fn apply(
        &self,
        system: &mut Real,
        choice: &EnvironmentChoice<'_>,
    ) -> impl Future<Output = bool>;

    /// True when the list has a counterpart for the part type `part`.
    fn has_part(&self, part: TypeId) -> bool;
}

impl<Real> Counterparts<Real> for () {
    async fn apply(&self, _system: &mut Real, _choice: &EnvironmentChoice<'_>) -> bool {
        false
    }

    fn has_part(&self, _part: TypeId) -> bool {
        false
    }
}

impl<Real, Earlier, Part, Apply> Counterparts<Real> for (Earlier, Counterpart<Part, Apply>)
where
    Earlier: Counterparts<Real>,
    Part: Environment,
    Apply: AsyncFn(&mut Real, &Part::Choice),
{
    async fn apply(&self, system: &mut Real, choice: &EnvironmentChoice<'_>) -> bool {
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

    fn has_part(&self, part: TypeId) -> bool {
        part == TypeId::of::<Part>() || self.0.has_part(part)
    }
}

impl<M, Real, Start, Parts, Project> System<M> for RealWorld<Real, Start, Parts, Project>
where
    M: Model,
    M::Projection: PartialEq,
    Start: AsyncFn() -> Real,
    Parts: Counterparts<Real>,
    Project: AsyncFn(&mut Real) -> M::Projection,
{
    async fn replay(&self, model: &M, path: &Path<M>) -> Result<(), Mismatch> {
        let mut running = RunningWorld {
            world: self,
            model,
            system: (self.start)().await,
        };
        replay_path(model, &mut running, path).await
    }
}

/// One real system that a [`RealWorld`] started, for the replay of one path.
struct RunningWorld<'run, M, Real, Start, Parts, Project> {
    world: &'run RealWorld<Real, Start, Parts, Project>,
    model: &'run M,
    system: Real,
}

impl<M, Real, Start, Parts, Project> RunningSystem<M>
    for RunningWorld<'_, M, Real, Start, Parts, Project>
where
    M: Model,
    Parts: Counterparts<Real>,
    Project: AsyncFn(&mut Real) -> M::Projection,
{
    async fn apply(&mut self, choice: &M::Choice) {
        let Some(choice) = self.model.environment_choice(choice) else {
            panic!(
                "`RealWorld` replays only a `World`. For a model that you write by hand, use a \
                 `RealModel`."
            );
        };
        if !self.world.parts.apply(&mut self.system, &choice).await {
            panic!("{}", missing_counterpart(choice.kind));
        }
    }

    async fn project(&mut self) -> M::Projection {
        (self.world.projection)(&mut self.system).await
    }
}

/// The message when the real world has no counterpart for the part of a choice.
fn missing_counterpart(kind: PartKind) -> String {
    match kind {
        PartKind::AllInputs => {
            "The real world does not say how to give an input to the real system. \
                                Define it with `.handle_input(..)` on the `RealWorld`."
                .to_owned()
        }
        PartKind::Environment { type_name } => {
            let part = short_type_name(type_name);
            format!(
                "The real world does not say how to make a choice of the environment part \
                 `{part}` happen on the real system. Define it with `.environment::<{part}>(..)` \
                 on the `RealWorld`."
            )
        }
    }
}

/// Removes the module path from each type in `type_name`, including the type arguments. For
/// example, `a::Network<b::Frame>` becomes `Network<Frame>`.
pub(super) fn short_type_name(type_name: &str) -> String {
    let mut short = String::new();
    let mut path = String::new();
    for character in type_name.chars() {
        if character.is_alphanumeric() || character == '_' || character == ':' {
            path.push(character);
        } else {
            short.push_str(last_segment(&path));
            path.clear();
            short.push(character);
        }
    }
    short.push_str(last_segment(&path));
    short
}

fn last_segment(path: &str) -> &str {
    path.rsplit("::").next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::short_type_name;

    #[test]
    fn a_short_type_name_keeps_the_type_arguments() {
        assert_eq!(short_type_name("a::b::Network"), "Network");
        assert_eq!(
            short_type_name("a::Network<b::Frame, (c::Peer, u8)>"),
            "Network<Frame, (Peer, u8)>"
        );
    }
}
