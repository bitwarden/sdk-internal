//! What a peer keeps for a user that logs out while the process keeps running.

use crate::prelude::*;

/// A peer forgets a logged-out user, and only that user
///
/// ```text
/// user A: follower UNLOCKED --log out--> nothing recorded
/// user B: follower UNLOCKED -----------> UNLOCKED
/// ```
#[tokio::test]
async fn logout_forgets_only_that_user() {
    let user_a = test_user(TestUserId::A);
    let user_b = test_user(TestUserId::B);
    let simple = SimpleTopology::make(harness::FAST_DELAYS).await;

    // 1. Unlock both users; the follower must have recorded both.
    for user in [&user_a, &user_b] {
        simple.follower.manual_unlock(user.id, &user.key).await;
        wait_for_devices_reaching_state(TargetLockState::Unlocked, &simple.topology, user).await;
    }
    assert!(simple.follower.recorded_date(user_a.id).is_some());
    let user_b_date = wait_for_one_recorded_date(&simple.topology, user_b.id).await;

    // 2. Log user A out of the follower. The leader still holds the unlock and keeps syncing it.
    simple.follower.log_out(user_a.id);
    bitwarden_threading::time::sleep(GRACE).await;

    // 3. The follower has nothing recorded for user A. User B is unaffected.
    assert_eq!(simple.follower.recorded_date(user_a.id), None);
    assert_eq!(simple.follower.recorded_date(user_b.id), Some(user_b_date));
    assert_user_state(TargetLockState::Unlocked, &simple.topology, &user_b);
}
