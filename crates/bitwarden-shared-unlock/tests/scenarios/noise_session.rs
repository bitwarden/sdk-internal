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

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock is after the Unix epoch")
        .as_secs()
}

/// The leader re-handshakes while the follower has a send in flight. The follower must keep the
/// new session, so lock state propagates without a session reset
///
/// ```text
/// follower: send in flight ......... send completes
/// leader:        re-handshake --->
/// then: leader UNLOCKED A ---> follower, follower UNLOCKED B ---> leader
/// ```
#[tokio::test]
async fn unlock_propagates_after_rehandshake_during_send() {
    let user_a = test_user(TestUserId::A);
    let user_b = test_user(TestUserId::B);
    let simple = SimpleTopology::make(harness::FAST_DELAYS).await;
    edit_session(&simple.follower, |_| {}).await;

    // 1. Stall the follower's next send, holding the session it read.
    let mut stall = simple.follower.stall_next_send();
    tokio::time::timeout(Duration::from_secs(5), stall.reached())
        .await
        .expect("the follower should send");

    // 2. Expire the leader's session; its next sync re-handshakes.
    edit_session(&simple.leader, |session| {
        backdate(session, REHANDSHAKE_INTERVAL_SECS + 1)
    })
    .await;
    tokio::time::timeout(NO_RESET_BOUND, async {
        while !holds_fresh_session(&simple.leader).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the leader should re-handshake");

    // 3. Let the follower's send complete, then unlock on both sides; both must propagate.
    stall.release();
    simple.leader.manual_unlock(user_a.id, &user_a.key).await;
    simple.follower.manual_unlock(user_b.id, &user_b.key).await;
    tokio::time::timeout(NO_RESET_BOUND, async {
        wait_for_devices_reaching_state(TargetLockState::Unlocked, &simple.topology, &user_a).await;
        wait_for_devices_reaching_state(TargetLockState::Unlocked, &simple.topology, &user_b).await;
    })
    .await
    .expect("both unlocks should propagate without a session reset");
}

/// Whether every session `device` holds was established within the re-handshake interval.
async fn holds_fresh_session(device: &harness::SimulatedDevice) -> bool {
    let fresh = std::sync::atomic::AtomicBool::new(true);
    device
        .edit_sessions(|session| {
            let time = session["state"]["last_handshake_time"]
                .as_u64()
                .expect("handshake time is a number");
            if time <= now_secs() - REHANDSHAKE_INTERVAL_SECS {
                fresh.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        })
        .await;
    fresh.load(std::sync::atomic::Ordering::SeqCst)
}
