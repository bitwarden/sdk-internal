//! Replay of model paths against a small "real system": a counter in a tokio task.

use std::time::Duration;

use bitwarden_test::model_check::{Paths, RealSystem, ReplayErrorKind, replay, replay_all};
use tokio::sync::{mpsc, oneshot};

use crate::counter::{Counter, CounterChoice, CounterProjection};

enum Command {
    Apply(CounterChoice),
    Read(oneshot::Sender<u32>),
}

/// A counter that runs in its own task and takes a second to count up. With `planted_bug`, a
/// reset from 2 or more leaves the counter at 1.
struct RealCounter {
    commands: mpsc::UnboundedSender<Command>,
}

impl RealCounter {
    fn start(planted_bug: bool) -> Self {
        let (commands, mut receiver) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut count = 0;
            while let Some(command) = receiver.recv().await {
                match command {
                    Command::Apply(CounterChoice::Increment) => {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        count += 1;
                    }
                    Command::Apply(CounterChoice::Reset) => {
                        count = if planted_bug && count >= 2 { 1 } else { 0 };
                    }
                    Command::Read(reply) => {
                        let _ = reply.send(count);
                    }
                }
            }
        });
        Self { commands }
    }
}

impl RealSystem<Counter> for RealCounter {
    async fn apply(&mut self, choice: &CounterChoice) {
        self.commands
            .send(Command::Apply(choice.clone()))
            .expect("the counter task runs");
    }

    async fn project(&mut self) -> CounterProjection {
        let (reply, receive) = oneshot::channel();
        self.commands
            .send(Command::Read(reply))
            .expect("the counter task runs");
        CounterProjection {
            count: receive.await.expect("the counter task replies"),
        }
    }
}

#[test]
fn paths_up_to_a_depth_are_every_choice_sequence() {
    let model = Counter { bound: 2 };
    let paths = Paths::up_to_depth(&model, 6).list();

    // At 0, the only possible choice is to count up. At 1, both choices are possible. At 2, only
    // the reset is possible. So from 0, there are 5 sequences of six steps.
    assert_eq!(paths.len(), 5);
    assert!(paths.iter().all(|path| path.len() == 6));
    assert_eq!(
        paths[0].choices().cloned().collect::<Vec<_>>(),
        [
            CounterChoice::Increment,
            CounterChoice::Increment,
            CounterChoice::Reset,
            CounterChoice::Increment,
            CounterChoice::Increment,
            CounterChoice::Reset,
        ]
    );
}

#[test]
fn a_sample_of_paths_is_deterministic() {
    let model = Counter { bound: 3 };
    let all = Paths::up_to_depth(&model, 8).list();
    let sample = Paths::up_to_depth(&model, 8).sample(4).list();
    let again = Paths::up_to_depth(&model, 8).sample(4).list();

    assert!(all.len() > 4);
    assert_eq!(sample.len(), 4);
    assert_eq!(sample, again);
    assert!(sample.iter().all(|path| all.contains(path)));
    assert_eq!(
        Paths::up_to_depth(&model, 8).sample(all.len() + 1).list(),
        all
    );
}

#[tokio::test(start_paused = true)]
async fn a_real_system_that_matches_the_model_replays_every_path() {
    let model = Counter { bound: 3 };
    let started = tokio::time::Instant::now();

    replay_all(&model, Paths::up_to_depth(&model, 6), async |_initial| {
        RealCounter::start(false)
    })
    .await
    .unwrap();

    // The real counter sleeps each time that it counts up. The paused clock skips the sleeps.
    assert!(started.elapsed() >= Duration::from_secs(6));
}

#[tokio::test(start_paused = true)]
async fn a_planted_bug_fails_with_a_readable_diff() {
    let model = Counter { bound: 3 };
    let paths = Paths::up_to_depth(&model, 6).list();

    let mut system = RealCounter::start(true);
    let mismatch = replay(&model, &mut system, &paths[0])
        .await
        .expect_err("the planted bug shows on the first path");

    assert_eq!(mismatch.step, 4);
    let ReplayErrorKind::Projection { diff } = &mismatch.kind else {
        panic!("expected a projection mismatch: {mismatch}");
    };
    assert_eq!(
        diff,
        "  CounterProjection {\n-     count: 0,\n+     count: 1,\n  }"
    );
    let text = mismatch.to_string();
    assert!(
        text.starts_with("The real system and the model disagree after step 4.\n"),
        "{text}"
    );
    assert!(
        text.contains("  1. count up\n  2. count up\n  3. count up\n  4. reset to 0\n"),
        "{text}"
    );
    assert!(
        text.contains("Projection (- model, + real system):"),
        "{text}"
    );
}

#[tokio::test(start_paused = true)]
async fn replay_all_stops_at_the_first_mismatch() {
    let model = Counter { bound: 3 };
    let result = replay_all(&model, Paths::up_to_depth(&model, 6), async |_initial| {
        RealCounter::start(true)
    })
    .await;
    assert!(result.is_err());
}
