//! Lock state keeps propagating when the Noise session between two peers breaks, over
//! [`SimpleTopology`]:
//!
//! ```text
//! follower (browser)
//!     |
//! leader (desktop)
//! ```

use crate::prelude::*;

/// Waits until `device` holds a Noise session, then rewrites it with `edit`.
async fn edit_session(device: &harness::SimulatedDevice, edit: impl Fn(&mut serde_json::Value)) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while device.edit_sessions(&edit).await == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a Noise session should be established");
}

/// Backdates a serialized session by `secs`.
fn backdate(session: &mut serde_json::Value, secs: u64) {
    let time = &mut session["state"]["last_handshake_time"];
    *time = (time.as_u64().expect("handshake time is a number") - secs).into();
}

/// A leader whose session keys no longer match its follower's recovers, so an unlock still
/// propagates
///
/// ```text
/// follower UNLOCKED
///     |      (leader cannot decrypt the follower)
/// leader LOCKED --> UNLOCKED
/// ```
#[tokio::test]
async fn unlock_propagates_after_session_desync() {
    let user = test_user(TestUserId::A);
    let simple = SimpleTopology::make(harness::FAST_DELAYS).await;

    // 1. Corrupt the leader's receive key, on a session past the post-handshake grace.
    edit_session(&simple.leader, |session| {
        session["state"]["receive_key"] = serde_json::to_value([0u8; 32]).expect("key serializes");
        backdate(session, 10);
    })
    .await;

    // 2. Unlock the follower; the leader must recover the session and become unlocked.
    simple.follower.manual_unlock(user.id, &user.key).await;
    wait_for_devices_reaching_state(TargetLockState::Unlocked, &simple.topology, &user).await;
}

/// Noise re-handshakes sessions older than this many seconds.
const REHANDSHAKE_INTERVAL_SECS: u64 = 300;

/// Shorter than the handshake timeout after which a desynced session is reset.
const NO_RESET_BOUND: Duration = Duration::from_secs(1);

/// Both sides of a session age past the re-handshake interval together. When both then send at
/// once, lock state propagates without a session reset
///
/// ```text
/// follower UNLOCKED A ---> leader UNLOCKED A
/// leader   UNLOCKED B ---> follower UNLOCKED B
/// (sent at once, both sessions expired)
/// ```
#[tokio::test]
async fn unlock_propagates_after_both_sessions_expire() {
    let user_a = test_user(TestUserId::A);
    let user_b = test_user(TestUserId::B);
    let simple = SimpleTopology::make(harness::FAST_DELAYS).await;

    // 1. Expire the session on both sides.
    for device in [&simple.leader, &simple.follower] {
        edit_session(device, |session| {
            backdate(session, REHANDSHAKE_INTERVAL_SECS + 1)
        })
        .await;
    }

    // 2. Unlock a different user on each side while delivery is held, so both sends find an expired
    //    session before either peer hears from the other.
    simple.topology.hold_delivery();
    let follower = simple.follower.clone();
    let leader = simple.leader.clone();
    let unlocks = tokio::spawn(async move {
        tokio::join!(
            follower.manual_unlock(user_a.id, &user_a.key),
            leader.manual_unlock(user_b.id, &user_b.key),
        );
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    simple.topology.release_delivery();
    unlocks.await.expect("unlock task should not panic");

    // 3. Both unlocks must propagate.
    let (user_a, user_b) = (test_user(TestUserId::A), test_user(TestUserId::B));
    tokio::time::timeout(NO_RESET_BOUND, async {
        wait_for_devices_reaching_state(TargetLockState::Unlocked, &simple.topology, &user_a).await;
        wait_for_devices_reaching_state(TargetLockState::Unlocked, &simple.topology, &user_b).await;
    })
    .await
    .expect("both unlocks should propagate without a session reset");

    // 4. Both sides must hold a re-established session, not the expired one.
    for device in [&simple.leader, &simple.follower] {
        device
            .edit_sessions(|session| {
                let time = session["state"]["last_handshake_time"]
                    .as_u64()
                    .expect("handshake time is a number");
                assert!(
                    time > now_secs() - REHANDSHAKE_INTERVAL_SECS,
                    "{} still holds the expired session",
                    device.name()
                );
            })
            .await;
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock is after the Unix epoch")
        .as_secs()
}
