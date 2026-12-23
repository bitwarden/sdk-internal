//! The check of the peers: the tests, and the functions that `main` calls.

pub mod replay;
pub mod rules;
pub mod world;

use bitwarden_test::model_check::{
    CheckReport, Checker, Model, Outcome, Path, ReplayReport, Replayer,
};

use self::{
    replay::{Version, network::Fault, real_peers},
    rules::{AppProjection, AppRules},
    world::{two_deduplicating_peers, two_peers},
};

/// The number of steps of the paths that the replay tests replay.
const REPLAY_DEPTH: usize = 8;

/// Finds every reachable state of `world`, a world of [`two_peers`], and checks the rules in each
/// one. The assertion prints the report.
pub fn check_peers<M: Model<Projection = AppProjection>>(world: M) -> CheckReport<M> {
    let report = Checker::new(world)
        // This version of the peer has a known bug: it does not check for duplicates. When an
        // acknowledgement is late or lost, the sender sends the message again, and the receiver
        // gives the copy to the app a second time. The failing exception says that the checker
        // must find this bug. It also shows that `message_delivered_twice` can fail at all: a
        // rule that never fails, even on code with a bug, proves nothing.
        // `check_deduplicating_peers` checks the version that fixes the bug, and every rule passes.
        .rules(AppRules::all_rules().with_failing_exception(AppRules::MessageDeliveredTwice))
        .run();
    report.assert_all_pass();
    report
}

/// Checks the peers that give each message to the app only once. Every rule passes.
pub fn check_deduplicating_peers() {
    Checker::new(two_deduplicating_peers())
        .rules(AppRules::all_rules())
        .run()
        .assert_all_pass();
}

/// Reads the report as data: the result of a failing rule contains its shortest path.
pub fn shortest_double_delivery<M: Model>(report: &CheckReport<M>) -> &Path<M> {
    let result = report
        .rule(AppRules::MessageDeliveredTwice)
        .expect("the rule exists");
    let Outcome::Fails(shortest) = &result.outcome else {
        panic!("message_delivered_twice does not fail:\n{report}");
    };
    &shortest.path
}

/// Replays every path of up to [`REPLAY_DEPTH`] steps of the world of deduplicating peers against
/// real deduplicating peers. The assertion prints the first path where they disagree.
pub async fn replay_deduplicating_peers() {
    Replayer::new(
        two_deduplicating_peers(),
        real_peers(Version::DeduplicatingPeer, Fault::None),
    )
    .max_depth(REPLAY_DEPTH)
    .run()
    .await
    .assert_all_match();
}

/// Replays every path of up to [`REPLAY_DEPTH`] steps of the world of [`Peer`] against real peers,
/// and the paths of the check, which include the shortest double delivery. So the real peers give
/// the message to the app twice too.
///
/// [`Peer`]: crate::peer::Peer
pub async fn replay_peers() {
    let report = check_peers(two_peers());
    Replayer::new(two_peers(), real_peers(Version::Peer, Fault::None))
        .max_depth(REPLAY_DEPTH)
        .paths_from(&report)
        .run()
        .await
        .assert_all_match();
}

#[test]
fn a_resent_message_reaches_the_app_twice() {
    check_peers(two_peers());
}

/// The timer of `a` fires while the acknowledgement of `b` is still in flight. A lost
/// acknowledgement gives a double delivery too, but its path is one step longer.
#[test]
fn the_shortest_double_delivery_is_a_late_acknowledgement() {
    let report = check_peers(two_peers());
    assert_eq!(
        shortest_double_delivery(&report).to_string(),
        "1. the app asks a to send 1 to b\n\
         2. the network delivers Data(1) from a to b\n\
         3. the retry timer of a fires\n\
         4. the network delivers Data(1) from a to b\n"
    );
}

#[test]
fn a_deduplicating_peer_gives_each_message_to_the_app_once() {
    check_deduplicating_peers();
}

#[tokio::test]
async fn the_real_peers_follow_the_world() {
    replay_peers().await;
}

#[tokio::test]
async fn the_real_deduplicating_peers_follow_the_world() {
    replay_deduplicating_peers().await;
}

/// Replays the world of deduplicating peers against a real system with a planted fault: the test
/// network loses the second data frame that the world delivers. Returns the report, which has the
/// mismatches. Five steps are enough to find the fault.
pub async fn replay_with_planted_fault() -> ReplayReport {
    Replayer::new(
        two_deduplicating_peers(),
        real_peers(Version::DeduplicatingPeer, Fault::LoseSecondDataFrame),
    )
    .max_depth(5)
    .run()
    .await
}

/// A replay finds a real system that does not do what the world does. The fault here is planted in
/// the test network, so the production driver stays as it is. In real use, replay finds bugs in
/// the driver like these:
///
/// - The driver performs only the first output of a step.
/// - The driver handles two inputs at the same time, and finishes them in a different order.
/// - The driver acknowledges a frame before it gives the message to the app.
///
/// On the first path, the second data frame is `Data(2)`. So the app at `b` never gets message 2.
#[tokio::test]
async fn replay_finds_a_real_system_that_does_not_follow_the_world() {
    let report = replay_with_planted_fault().await;
    assert!(!report.mismatches.is_empty(), "{report}");
    assert_eq!(
        report.mismatches[0].to_string(),
        "The real system and the model disagree after step 5.
Path:
  1. the app asks a to send 1 to b
  2. the network delivers Data(1) from a to b
  3. the network delivers Ack(1) from b to a
  4. the app asks a to send 2 to b
  5. the network delivers Data(2) from a to b
Projection (- model, + real system):
    AppProjection {
        messages: [
            1,
            2,
        ],
        delivered: [
            1,
  -         2,
        ],
        copies_received: 0,
        rejected: [],
        acknowledged: [
            1,
        ],
        gave_up: [],
    }
"
    );
}

/// The production timer of the driver: when no acknowledgement comes, the peer sends the message
/// again after each [`RETRY_AFTER`]. After [`MAX_ATTEMPTS`] attempts, it gives up, and `send`
/// returns `GaveUp`. The paused clock skips the wait.
///
/// [`MAX_ATTEMPTS`]: crate::peer::MAX_ATTEMPTS
#[tokio::test(start_paused = true)]
async fn a_real_timer_sends_the_message_again_until_the_peer_gives_up() {
    use tokio::sync::mpsc;

    use crate::{
        peer::{Frame, MAX_ATTEMPTS, Peer},
        peer_driver::{Outputs, PeerDriver, RETRY_AFTER, SendError, TokioTimer},
    };

    let (network, mut frames) = mpsc::unbounded_channel();
    let (app, _app) = mpsc::unbounded_channel();
    let timer = Box::new(TokioTimer::default());
    let peer = PeerDriver::start(
        "a",
        Peer::handle,
        Peer::Idle,
        Outputs {
            network,
            app,
            timer,
        },
    );

    let sent = tokio::time::Instant::now();
    let result = peer.send("b", 1).await;

    assert_eq!(result, Err(SendError::GaveUp));
    assert_eq!(sent.elapsed(), RETRY_AFTER * u32::from(MAX_ATTEMPTS));
    for _ in 0..MAX_ATTEMPTS {
        let frame = frames.try_recv().expect("the peer sent a frame");
        assert_eq!(frame.frame, Frame::Data(1));
    }
    assert!(frames.try_recv().is_err(), "the peer sent no more frames");
}
