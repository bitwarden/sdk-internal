//! Replay of world paths against a real system with `RealWorld`.

use bitwarden_test::model_check::{
    ComponentId, Environment, Finite, MismatchKind, Model, RealWorld, ReplayReport, Replayer, World,
};

use crate::counter::Counter;

/// A counter that counts up to 2, and then ignores `Up`.
fn count(count: &u8, _up: &Up) -> u8 {
    (*count + 1).min(2)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
struct Up;

/// The real counter.
struct RealCounter {
    count: u8,
    variant: Variant,
}

/// Which real counter a test starts.
#[derive(Clone, Copy)]
enum Variant {
    /// The counter counts like the model.
    Correct,
    /// The counter stops counting at this value.
    StuckAt(u8),
}

impl RealCounter {
    fn start(variant: Variant) -> Self {
        Self { count: 0, variant }
    }

    fn up(&mut self) {
        match self.variant {
            Variant::StuckAt(stuck) if self.count >= stuck => {}
            _ => self.count = (self.count + 1).min(2),
        }
    }
}

/// The panic message of the first mismatch of `report`.
fn panic_message(report: &ReplayReport) -> &str {
    let MismatchKind::Panic { message } = &report.mismatches[0].kind else {
        panic!("expected a panic: {report}");
    };
    message
}

#[test]
fn a_real_system_that_follows_the_world_replays_every_path() {
    let world = World::single(0, count).state_as_projection();
    let real = RealWorld::new(async || RealCounter::start(Variant::Correct))
        .handle_input(async |counter, _up: &Up| counter.up())
        .project_with(async |counter| counter.count);

    let report = futures::executor::block_on(Replayer::new(world, real).max_depth(4).run());

    assert_eq!(report.paths, 1);
    report.assert_all_match();
}

#[test]
fn a_mismatch_names_the_step_and_shows_the_diff() {
    let world = World::single(0, count).state_as_projection();
    let real = RealWorld::new(async || RealCounter::start(Variant::StuckAt(1)))
        .handle_input(async |counter, _up: &Up| counter.up())
        .project_with(async |counter| counter.count);

    let report = futures::executor::block_on(Replayer::new(world, real).max_depth(4).run());

    let mismatch = &report.mismatches[0];
    assert_eq!(mismatch.step, 2);
    assert_eq!(
        mismatch.to_string(),
        "The real system and the model disagree after step 2.\n\
         Path:\n  1. Up\n  2. Up\n  3. Up\n  4. Up\n\
         Projection (- model, + real system):\n  - 2\n  + 1\n"
    );
}

/// Sends `Up` to the component `counter`, at any time.
struct Pusher;

impl Environment for Pusher {
    type Input = Up;
    type Output = ();
    type State = ();
    type Choice = ();

    fn initial_state(&self) {}

    fn choices(&self, _state: &()) -> Vec<()> {
        vec![()]
    }

    fn apply(&self, _state: &mut (), _choice: &()) -> Option<Vec<(ComponentId, Up)>> {
        Some(vec![("counter", Up)])
    }
}

#[test]
fn a_single_world_without_handle_input_names_the_missing_call() {
    let world = World::single(0, count).state_as_projection();
    let real = RealWorld::new(async || RealCounter::start(Variant::Correct))
        .project_with(async |counter| counter.count);

    let report = futures::executor::block_on(Replayer::new(world, real).max_depth(1).run());

    assert_eq!(
        panic_message(&report),
        "The real world does not say how to give an input to the real system. Define it with \
         `.handle_input(..)` on the `RealWorld`."
    );
}

#[test]
fn a_part_with_no_counterpart_names_the_part() {
    let world = World::new(|count: &u8, up: &Up| (self::count(count, up), vec![]))
        .component("counter", 0)
        .environment(Pusher)
        .project_with(|world| *world.component("counter"));
    let real = RealWorld::new(async || RealCounter::start(Variant::Correct))
        .project_with(async |counter| counter.count);

    let report = futures::executor::block_on(Replayer::new(world, real).max_depth(1).run());

    assert_eq!(
        panic_message(&report),
        "The real world does not say how to make a choice of the environment part `Pusher` \
         happen on the real system. Define it with `.environment::<Pusher>(..)` on the \
         `RealWorld`."
    );
}

#[test]
fn a_model_written_by_hand_is_a_mismatch() {
    let model = Counter { bound: 2 };
    let start = model.project(&0);
    let real = RealWorld::new(async || ()).project_with(async |()| start.clone());

    let report = futures::executor::block_on(Replayer::new(model, real).max_depth(1).run());

    assert!(panic_message(&report).starts_with("`RealWorld` replays only a `World`"));
}

#[test]
#[should_panic(
    expected = "the real world already has a counterpart for the environment part \
                           `Pusher`. A real world can have one counterpart for each part type."
)]
fn a_second_counterpart_for_one_part_type_panics() {
    let _real = RealWorld::new(async || RealCounter::start(Variant::Correct))
        .environment::<Pusher>(async |counter, _choice| counter.up())
        .environment::<Pusher>(async |counter, _choice| counter.up());
}
