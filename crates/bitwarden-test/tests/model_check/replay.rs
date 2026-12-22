//! Replay of the paths of a model written by hand against a small real system: a counter in a
//! tokio task.

use std::time::Duration;

use bitwarden_test::model_check::{Checker, MismatchKind, RealModel, Replayer, System};
use tokio::sync::{mpsc, oneshot};

use crate::counter::{Counter, CounterChoice, CounterProjection, counter_rules};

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

    fn apply(&self, choice: &CounterChoice) {
        self.commands
            .send(Command::Apply(choice.clone()))
            .expect("the counter task runs");
    }

    async fn project(&self) -> CounterProjection {
        let (reply, receive) = oneshot::channel();
        self.commands
            .send(Command::Read(reply))
            .expect("the counter task runs");
        CounterProjection {
            count: receive.await.expect("the counter task replies"),
        }
    }
}

/// The real system behind [`Counter`]: a new [`RealCounter`] for each path.
fn real_counter(planted_bug: bool) -> impl System<Counter> {
    RealModel::new(async move || RealCounter::start(planted_bug))
        .handle_choice(async |counter, choice: &CounterChoice| counter.apply(choice))
        .project_with(async |counter| counter.project().await)
}

#[tokio::test(start_paused = true)]
async fn the_replayer_replays_every_path_up_to_the_depth() {
    let started = tokio::time::Instant::now();

    let report = Replayer::new(Counter { bound: 2 }, real_counter(false))
        .max_depth(6)
        .run()
        .await;

    // At 0, the only possible choice is to count up. At 1, both choices are possible. At 2, only
    // the reset is possible. So from 0, there are 5 sequences of six steps.
    assert_eq!(report.paths, 5);
    report.assert_all_match();
    // The real counter sleeps each time that it counts up. The paused clock skips the sleeps.
    assert!(started.elapsed() >= Duration::from_secs(6));
}

#[tokio::test(start_paused = true)]
async fn a_sample_keeps_a_fixed_number_of_paths() {
    let replayer = Replayer::new(Counter { bound: 3 }, real_counter(false))
        .max_depth(8)
        .sample(4);

    assert_eq!(replayer.run().await.paths, 4);
    assert_eq!(replayer.seed(7).run().await.paths, 4);
}

#[tokio::test(start_paused = true)]
async fn the_paths_of_a_report_are_replayed_too() {
    let model = Counter { bound: 3 };
    let report = Checker::new(model.clone()).rules(counter_rules(3)).run();
    let shortest_paths = report
        .rules
        .iter()
        .filter(|rule| rule.outcome.shortest_path().is_some())
        .count();

    let replay = Replayer::new(model, real_counter(false))
        .max_depth(0)
        .paths_from(&report)
        .run()
        .await;

    // Depth 0 gives one path with no steps.
    assert_eq!(replay.paths, 1 + shortest_paths);
    replay.assert_all_match();
}

#[tokio::test(start_paused = true)]
async fn a_planted_bug_fails_with_a_readable_diff() {
    let report = Replayer::new(Counter { bound: 3 }, real_counter(true))
        .max_depth(6)
        .run()
        .await;

    let mismatch = &report.mismatches[0];
    assert_eq!(mismatch.step, 4);
    let MismatchKind::Projection { diff } = &mismatch.kind else {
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
#[should_panic(expected = "Replay: the real system and the model disagree on")]
async fn the_assertion_panics_with_the_first_mismatch() {
    Replayer::new(Counter { bound: 3 }, real_counter(true))
        .max_depth(6)
        .run()
        .await
        .assert_all_match();
}
