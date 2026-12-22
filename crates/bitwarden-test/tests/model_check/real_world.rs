//! Replay of world paths against a real system with `RealWorld`.

use bitwarden_test::model_check::{
    ComponentId, Environment, Finite, MismatchKind, Model, RealWorld, Replayer, World,
};

use crate::counter::Counter;

/// A counter that counts up to 2.
fn count(count: &u8, _up: &Up) -> Option<u8> {
    (*count < 2).then(|| count + 1)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
struct Up;

/// The real counter.
struct RealCounter {
    count: u8,
    /// The value at which the counter stays. `u8::MAX` for a counter with no bug.
    stays_at: u8,
}

impl RealCounter {
    fn up(&mut self) {
        if self.count < self.stays_at {
            self.count += 1;
        }
    }
}

#[test]
fn a_real_system_that_follows_the_world_replays_every_path() {
    let world = World::single(0, count).state_as_projection();
    let real = RealWorld::new(async || RealCounter {
        count: 0,
        stays_at: u8::MAX,
    })
    .handle_input(async |counter, _up: &Up| counter.up())
    .project_with(async |counter| counter.count);

    let report = futures::executor::block_on(Replayer::new(world, real).max_depth(4).run());

    assert_eq!(report.paths, 1);
    report.assert_all_match();
}

#[test]
fn a_mismatch_names_the_step_and_shows_the_diff() {
    let world = World::single(0, count).state_as_projection();
    let real = RealWorld::new(async || RealCounter {
        count: 0,
        stays_at: 1,
    })
    .handle_input(async |counter, _up: &Up| counter.up())
    .project_with(async |counter| counter.count);

    let report = futures::executor::block_on(Replayer::new(world, real).max_depth(4).run());

    let mismatch = &report.mismatches[0];
    assert_eq!(mismatch.step, 2);
    assert_eq!(
        mismatch.to_string(),
        "The real system and the model disagree after step 2.\n\
         Path:\n  1. Up\n  2. Up\n\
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
fn a_part_with_no_counterpart_is_a_mismatch() {
    let world = World::new(|count: &u8, up: &Up| self::count(count, up).map(|next| (next, vec![])))
        .component("counter", 0)
        .environment(Pusher)
        .project_with(|world| *world.component("counter"));
    let real = RealWorld::new(async || RealCounter {
        count: 0,
        stays_at: u8::MAX,
    })
    .project_with(async |counter| counter.count);

    let report = futures::executor::block_on(Replayer::new(world, real).max_depth(1).run());

    let MismatchKind::Panic { message } = &report.mismatches[0].kind else {
        panic!("expected a panic: {report}");
    };
    assert!(message.starts_with("the real world has no counterpart for the environment part"));
}

#[test]
fn a_model_written_by_hand_is_a_mismatch() {
    let model = Counter { bound: 2 };
    let start = model.project(&0);
    let real = RealWorld::new(async || ()).project_with(async |()| start.clone());

    let report = futures::executor::block_on(Replayer::new(model, real).max_depth(1).run());

    let MismatchKind::Panic { message } = &report.mismatches[0].kind else {
        panic!("expected a panic: {report}");
    };
    assert!(message.starts_with("`RealWorld` replays only a `World`"));
}
