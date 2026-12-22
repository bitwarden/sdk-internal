//! The check of the peers. This file holds the `#[test]` functions, and the functions that `main`
//! calls. The other files in `tests/` are the parts that they use. The production code is at the
//! top of the example: the peers themselves are in `peer.rs` and `peer_driver.rs`.

pub mod network;
pub mod replay;
pub mod rules;
pub mod script;
pub mod test_network;
pub mod test_timers;
pub mod timers;
pub mod world;

use bitwarden_test::model_check::{
    Checker, Model, Outcome, Path, Paths, Replay, ReplayError, Report,
};

use self::{
    replay::{Version, real_peers},
    rules::{AppProjection, AppRules},
    world::{two_deduplicating_peers, two_peers},
};

/// The number of steps of the paths that the replay tests replay.
const REPLAY_DEPTH: usize = 8;

/// Finds every reachable state of `world`, a world of [`two_peers`], and checks the rules in each
/// one. The assertion prints the report.
pub fn check_peers<M: Model<Projection = AppProjection>>(world: M) -> Report<M> {
    let report = Checker::new(world)
        // This version of the peer has a known bug: it does not check for duplicates. When an
        // acknowledgement is late or lost, the sender sends the message again, and the receiver
        // gives the copy to the app a second time. The failing exception says that the checker
        // must find this bug. It also shows that `no_message_delivered_twice` can fail at all: a
        // rule that never fails, even on code with a bug, proves nothing.
        // `check_deduplicating_peers` checks the version that fixes the bug, and every rule passes.
        .rules(AppRules::all_rules().with_failing_exception(AppRules::NoMessageDeliveredTwice))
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
pub fn shortest_double_delivery<M: Model>(report: &Report<M>) -> &Path<M> {
    let result = report
        .rule(AppRules::NoMessageDeliveredTwice)
        .expect("the rule exists");
    let Outcome::Fails(example) = &result.outcome else {
        panic!("no_message_delivered_twice does not fail:\n{report}");
    };
    &example.path
}

/// Replays every path of up to [`REPLAY_DEPTH`] steps of the world of deduplicating peers against
/// real deduplicating peers.
pub async fn replay_deduplicating_peers() -> Result<(), ReplayError> {
    let world = two_deduplicating_peers();
    real_peers(Version::DeduplicatingPeer)
        .replay_all(&world, Paths::up_to_depth(&world, REPLAY_DEPTH))
        .await
}

/// Replays every path of up to [`REPLAY_DEPTH`] steps of the world of [`Peer`] against real peers,
/// and then the shortest path to a double delivery. The real peers give the message to the app
/// twice too.
///
/// [`Peer`]: crate::peer::Peer
pub async fn replay_peers() -> Result<(), ReplayError> {
    let world = two_peers();
    let real = real_peers(Version::Peer);
    real.replay_all(&world, Paths::up_to_depth(&world, REPLAY_DEPTH))
        .await?;
    let report = check_peers(two_peers());
    real.replay(&world, shortest_double_delivery(&report)).await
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
    replay_peers().await.unwrap();
}

#[tokio::test]
async fn the_real_deduplicating_peers_follow_the_world() {
    replay_deduplicating_peers().await.unwrap();
}

/// Replays the world of deduplicating peers against drivers with a planted bug: each driver drops
/// the second frame that it gets. Returns the mismatch that replay finds.
pub async fn replay_with_planted_bug() -> ReplayError {
    let world = two_deduplicating_peers();
    real_peers(Version::DeduplicatingPeerWithBug)
        .replay_all(&world, Paths::up_to_depth(&world, REPLAY_DEPTH))
        .await
        .expect_err("replay finds the planted bug")
}

/// On the first path, the second frame that `b` gets is `Data(2)`. So the app at `b` never gets
/// message 2.
#[tokio::test]
async fn replay_finds_a_bug_in_the_driver() {
    let mismatch = replay_with_planted_bug().await;
    assert_eq!(
        mismatch.to_string(),
        "The real system and the model disagree after step 5.
Path:
  1. the app asks a to send 1 to b
  2. the network delivers Data(1) from a to b
  3. the network delivers Ack(1) from b to a
  4. the app asks a to send 2 to b
  5. the network delivers Data(2) from a to b
  6. the network delivers Ack(2) from b to a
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
    }
"
    );
}

/// The production timer of the driver: when no acknowledgement comes, the peer sends the message
/// again after [`RETRY_AFTER`]. The paused clock skips the wait.
#[tokio::test(start_paused = true)]
async fn a_real_timer_sends_the_message_again() {
    use tokio::sync::mpsc;

    use crate::{
        peer::{Frame, Peer},
        peer_driver::{Outputs, PeerDriver, RETRY_AFTER, TokioTimer},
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

    peer.send("b", 1).await.unwrap();
    let sent = tokio::time::Instant::now();
    let first = frames.recv().await.unwrap();
    let second = frames.recv().await.unwrap();

    assert_eq!(first, second);
    assert_eq!(second.frame, Frame::Data(1));
    assert_eq!(sent.elapsed(), RETRY_AFTER);
}
