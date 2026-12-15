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
