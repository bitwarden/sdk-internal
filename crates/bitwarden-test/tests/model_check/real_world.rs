//! Replay of world paths against a real system with `RealWorld`.

use bitwarden_test::model_check::{
    ComponentId, Environment, Finite, Model, Paths, RealWorld, Replay, World,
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
    .handle_event(async |counter, _up: &Up| counter.up())
    .project_with(async |counter| counter.count);

    futures::executor::block_on(real.replay_all(&world, Paths::up_to_depth(&world, 4))).unwrap();
}

#[test]
fn a_mismatch_names_the_step_and_shows_the_diff() {
    let world = World::single(0, count).state_as_projection();
    let real = RealWorld::new(async || RealCounter {
        count: 0,
        stays_at: 1,
    })
    .handle_event(async |counter, _up: &Up| counter.up())
    .project_with(async |counter| counter.count);

    let mismatch =
        futures::executor::block_on(real.replay_all(&world, Paths::up_to_depth(&world, 4)))
            .expect_err("the counter stays at 1");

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
    type Event = Up;
    type Action = ();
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
#[should_panic(expected = "the real world has no counterpart for the environment part")]
fn a_part_with_no_counterpart_panics() {
    let world = World::new(|count: &u8, up: &Up| self::count(count, up).map(|next| (next, vec![])))
        .component("counter", 0)
        .environment(Pusher)
        .project_with(|world| *world.component("counter"));
    let real = RealWorld::new(async || RealCounter {
        count: 0,
        stays_at: u8::MAX,
    })
    .project_with(async |counter| counter.count);

    let _ = futures::executor::block_on(real.replay_all(&world, Paths::up_to_depth(&world, 1)));
}

#[test]
#[should_panic(expected = "`RealWorld` replays only a `World`")]
fn a_model_written_by_hand_panics() {
    let model = Counter { bound: 2 };
    let real = RealWorld::new(async || ()).project_with(async |()| model.project(&0));

    let _ = futures::executor::block_on(real.replay_all(&model, Paths::up_to_depth(&model, 1)));
}
