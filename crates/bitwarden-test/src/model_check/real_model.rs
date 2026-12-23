//! [`RealModel`]: the real system behind a model that you write by hand, for replay.

use std::marker::PhantomData;

use super::{
    Mismatch, Model, NoProjection, Path, System,
    replay::{RunningSystem, replay_path},
};

/// The real system behind a [`Model`] that you write by hand: how to start it, how to make a
/// choice of the model happen in it, and how to read its projection.
///
/// The builder has the same shape as [`RealWorld`](super::RealWorld):
///
/// - [`new`](RealModel::new) takes a function that starts the real system. The real system contains
///   the real component and the environment that it runs in. The environment can be real or a test
///   double.
/// - [`handle_choice`](RealModel::handle_choice) sets the function that makes one choice of the
///   model happen in the real system.
/// - [`project_with`](RealModel::project_with) sets the function that reads the projection of the
///   real system.
///
/// ```
/// # use bitwarden_test::model_check::{Model, RealModel, Replayer};
/// /// A counter that counts up to 2.
/// struct Counter;
///
/// impl Model for Counter {
///     type State = u8;
///     type Choice = ();
///     type Projection = u8;
///     type ChoiceProjection = ();
///
///     fn initial_states(&self) -> Vec<u8> {
///         vec![0]
///     }
///
///     fn choices(&self, _count: &u8) -> Vec<()> {
///         vec![()]
///     }
///
///     fn apply(&self, count: &u8, _up: &()) -> Option<u8> {
///         (*count < 2).then(|| count + 1)
///     }
///
///     fn project(&self, count: &u8) -> u8 {
///         *count
///     }
///
///     fn project_choice(&self, _choice: &Self::Choice) {}
/// }
///
/// /// The real counter.
/// struct RealCounter {
///     count: u8,
/// }
///
/// let real = RealModel::new(async || RealCounter { count: 0 })
///     .handle_choice(async |counter, _up: &()| counter.count += 1)
///     .project_with(async |counter| counter.count);
///
/// # futures::executor::block_on(async {
/// Replayer::new(Counter, real)
///     .run()
///     .await
///     .assert_all_match();
/// # });
/// ```
pub struct RealModel<Real, Start, Apply, Projection> {
    start: Start,
    apply: Apply,
    projection: Projection,
    system: PhantomData<fn() -> Real>,
}

impl<Real, Start> RealModel<Real, Start, (), NoProjection>
where
    Start: AsyncFn() -> Real,
{
    /// A real model with no choice function and no projection. `start` starts a new real system
    /// in the state that matches the initial state of the model. Replay starts one real system for
    /// each path.
    pub fn new(start: Start) -> Self {
        Self {
            start,
            apply: (),
            projection: NoProjection,
            system: PhantomData,
        }
    }
}

impl<Real, Start, Apply, Projection> RealModel<Real, Start, Apply, Projection> {
    /// Sets how the real system makes one choice of the model happen. `apply` returns when the
    /// projection can see all effects of the choice.
    pub fn handle_choice<Choice>(
        self,
        apply: impl AsyncFn(&mut Real, &Choice),
    ) -> RealModel<Real, Start, impl AsyncFn(&mut Real, &Choice), Projection> {
        RealModel {
            start: self.start,
            apply,
            projection: self.projection,
            system: PhantomData,
        }
    }

    /// Sets the function that reads the projection of the real system. It must return the same
    /// projection type as the model.
    pub fn project_with<New>(
        self,
        projection: impl AsyncFn(&mut Real) -> New,
    ) -> RealModel<Real, Start, Apply, impl AsyncFn(&mut Real) -> New> {
        RealModel {
            start: self.start,
            apply: self.apply,
            projection,
            system: PhantomData,
        }
    }
}

impl<M, Real, Start, Apply, Project> System<M> for RealModel<Real, Start, Apply, Project>
where
    M: Model,
    M::Projection: PartialEq,
    Start: AsyncFn() -> Real,
    Apply: AsyncFn(&mut Real, &M::Choice),
    Project: AsyncFn(&mut Real) -> M::Projection,
{
    async fn replay(&self, model: &M, path: &Path<M>) -> Result<(), Mismatch> {
        let mut running = RunningModel {
            real_model: self,
            system: (self.start)().await,
        };
        replay_path(model, &mut running, path).await
    }
}

/// One real system that a [`RealModel`] started, for the replay of one path.
struct RunningModel<'run, Real, Start, Apply, Project> {
    real_model: &'run RealModel<Real, Start, Apply, Project>,
    system: Real,
}

impl<M, Real, Start, Apply, Project> RunningSystem<M>
    for RunningModel<'_, Real, Start, Apply, Project>
where
    M: Model,
    Apply: AsyncFn(&mut Real, &M::Choice),
    Project: AsyncFn(&mut Real) -> M::Projection,
{
    async fn apply(&mut self, choice: &M::Choice) {
        (self.real_model.apply)(&mut self.system, choice).await;
    }

    async fn project(&mut self) -> M::Projection {
        (self.real_model.projection)(&mut self.system).await
    }
}
