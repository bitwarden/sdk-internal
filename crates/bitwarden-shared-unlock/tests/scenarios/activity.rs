//! User activity travelling with lock state, over [`SimpleTopology`]:
//!
//! ```text
//! follower (browser)
//!     |
//! leader (desktop)
//! ```
//!
//! Each device runs its vault timeout against the activity it holds. Activity on one device must
//! reach the others, or a device the user is not looking at times the session out while the user
//! is active elsewhere.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::prelude::*;

const EARLIER: u64 = 1_000_000;
const LATER: u64 = 2_000_000;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

fn wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Clock should be after the epoch")
        .as_millis() as u64
}

/// Activity recorded on a follower reaches its leader
///
/// ```text
/// follower active at LATER
///     |
/// leader   --> active at LATER
/// ```
#[tokio::test]
async fn follower_activity_reaches_leader() {
    let user = test_user(TestUserId::A);
    let simple = SimpleTopology::make(harness::FAST_DELAYS).await;

    simple.follower.record_activity(user.id, LATER);

    wait_for_activity(&simple.topology, &simple.leader, user.id, LATER).await;
}

/// Activity recorded on a leader reaches its follower
///
/// ```text
/// follower --> active at LATER
///     |
/// leader   active at LATER
/// ```
#[tokio::test]
async fn leader_activity_reaches_follower() {
    let user = test_user(TestUserId::A);
    let simple = SimpleTopology::make(harness::FAST_DELAYS).await;

    // 1. The follower must be known to the leader before the leader syncs to it.
    simple.follower.manual_unlock(user.id, &user.key).await;
    wait_for_devices_reaching_state(TargetLockState::Unlocked, &simple.topology, &user).await;

    // 2. Activity on the leader reaches the follower.
    simple.leader.record_activity(user.id, LATER);
    wait_for_activity(&simple.topology, &simple.follower, user.id, LATER).await;
}

/// An unlock carries the unlocking device's activity, and the receiving device holds it before it
/// unlocks
///
/// ```text
/// follower active at LATER, UNLOCKED
///     |
/// leader   active at EARLIER --> active at LATER --> UNLOCKED
/// ```
#[tokio::test]
async fn unlock_carries_activity_ahead_of_unlock() {
    let user = test_user(TestUserId::A);
    let simple = SimpleTopology::make(harness::FAST_DELAYS).await;
    simple.leader.record_activity(user.id, EARLIER);

    // 1. Record activity and unlock right away, inside one sync interval.
    simple.follower.record_activity(user.id, LATER);
    simple.follower.manual_unlock(user.id, &user.key).await;
    wait_for_devices_reaching_state(TargetLockState::Unlocked, &simple.topology, &user).await;

    // 2. The leader held the follower's activity when the protocol unlocked it.
    assert_eq!(
        simple.leader.store().activity_at_protocol_unlock(user.id),
        Some(Some(LATER)),
        "The leader must hold the unlocking device's activity before it unlocks",
    );
}

/// An older activity date never replaces a newer one, in either direction
///
/// ```text
/// follower active at EARLIER --> active at LATER
///     |
/// leader   active at LATER   (stays)
/// ```
#[tokio::test]
async fn older_activity_never_replaces_newer() {
    let user = test_user(TestUserId::A);
    let simple = SimpleTopology::make(harness::FAST_DELAYS).await;
    simple.leader.record_activity(user.id, LATER);
    simple.follower.record_activity(user.id, EARLIER);

    // 1. Let the two exchange syncs in both directions.
    simple.follower.manual_unlock(user.id, &user.key).await;
    wait_for_devices_reaching_state(TargetLockState::Unlocked, &simple.topology, &user).await;

    // 2. Both converge on the newer date.
    wait_for_activity(&simple.topology, &simple.follower, user.id, LATER).await;
    bitwarden_threading::time::sleep(GRACE).await;
    assert_eq!(
        simple.leader.store().activity(user.id),
        Some(LATER),
        "The leader must keep its newer activity",
    );
}

/// An activity date ahead of the receiving device's clock is capped at that clock
///
/// ```text
/// follower active at now + 1 day (skewed clock)
///     |
/// leader   --> active at most at its own now
/// ```
#[tokio::test]
async fn future_activity_is_capped() {
    let user = test_user(TestUserId::A);
    let simple = SimpleTopology::make(harness::FAST_DELAYS).await;

    simple
        .follower
        .record_activity(user.id, wall_clock_ms() + DAY_MS);
    bitwarden_threading::time::sleep(GRACE).await;

    let held = simple
        .leader
        .store()
        .activity(user.id)
        .expect("The leader must have received the follower's activity");
    assert!(
        held <= wall_clock_ms(),
        "The leader holds activity {held}, which is in its future",
    );
}
