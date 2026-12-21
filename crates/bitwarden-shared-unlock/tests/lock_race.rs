//! A lock made on this device while a peer's older unlock is being applied.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::Duration,
};

use bitwarden_core::UserId;
use bitwarden_crypto::SymmetricCryptoKey;
use bitwarden_encoding::B64;
use bitwarden_ipc::{
    Endpoint, HostId, InMemorySessionRepository, IpcClient, NoEncryptionCryptoProvider, Source,
    TestCommunicationBackend, TestIpcClient, TypedIncomingMessage,
};
use bitwarden_shared_unlock::{
    DeviceEvent, LockState, PeerLockState, SharedUnlockClient, SharedUnlockDriver,
    SharedUnlockPeer, SharedUnlockSync, TimestampedLockState,
};

const USER_ID: &str = "00000000-0000-0000-0000-000000000001";

/// Date of the peer's unlock. Any lock made during the test is newer.
const UNLOCKED_AT: u64 = 1;

/// The step of applying a peer's unlock at which the user locks this device.
#[derive(Clone, Copy, PartialEq)]
enum LockDuring {
    Relay,
    DriverUnlock,
}

/// A device that is locked once, while its peer is applying an unlock.
#[derive(Clone)]
struct RacingDevice(Arc<DeviceInner>);

struct DeviceInner {
    /// Taken when the lock is made, so it is made once.
    lock_during: Mutex<Option<LockDuring>>,
    unlocked: Mutex<bool>,
    peer: OnceLock<SharedUnlockPeer<RacingDevice>>,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("Should not be poisoned")
}

fn user_id() -> UserId {
    USER_ID.parse().expect("Should be a valid user id")
}

impl RacingDevice {
    async fn new(lock_during: LockDuring) -> Self {
        let device = Self(Arc::new(DeviceInner {
            lock_during: Mutex::new(Some(lock_during)),
            unlocked: Mutex::new(false),
            peer: OnceLock::new(),
        }));

        let ipc = TestIpcClient::new(
            NoEncryptionCryptoProvider,
            TestCommunicationBackend::new(),
            InMemorySessionRepository::new(HashMap::new()),
        );
        ipc.start(None).await.expect("IPC client should start");

        let peer = SharedUnlockPeer::create(device.clone(), Arc::new(ipc));
        peer.set_destinations(user_id(), vec![SharedUnlockClient::Desktop]);
        assert!(device.0.peer.set(peer).is_ok());

        device
    }

    fn peer(&self) -> &SharedUnlockPeer<Self> {
        self.0.peer.get().expect("Peer should be set")
    }

    fn is_unlocked(&self) -> bool {
        *guard(&self.0.unlocked)
    }

    /// Locks the vault and reports it, if the test asked for a lock at this step.
    async fn reach(&self, step: LockDuring) {
        if guard(&self.0.lock_during)
            .take_if(|during| *during == step)
            .is_none()
        {
            return;
        }

        *guard(&self.0.unlocked) = false;
        self.peer()
            .handle_device_event(DeviceEvent::ManualLock { user_id: user_id() })
            .await
            .expect("Event should be handled");
    }

    /// Handles the desktop app's unlock, during which the user locks this device.
    async fn receive_unlock(&self) {
        let user_key = SymmetricCryptoKey::try_from(B64::from([0x11; 64].to_vec()))
            .expect("A 64-byte key should be valid");
        let message = TypedIncomingMessage {
            payload: SharedUnlockSync {
                user_id: user_id(),
                state: TimestampedLockState {
                    lock_state: LockState::Unlocked { user_key },
                    changed_at: UNLOCKED_AT,
                },
                last_activity: None,
            },
            destination: Endpoint::BrowserBackground { id: HostId::Own },
            source: Source::DesktopRenderer,
        };

        self.peer()
            .receive_message(message)
            .await
            .expect("Sync should be handled");

        // The lock was made, and is what the peer recorded.
        assert!(guard(&self.0.lock_during).is_none());
        assert!(self.peer().recorded_changed_at(user_id()) > Some(UNLOCKED_AT));
    }
}

#[async_trait::async_trait]
impl SharedUnlockDriver for RacingDevice {
    async fn lock_user(&self, _user_id: UserId) -> Result<(), ()> {
        *guard(&self.0.unlocked) = false;
        Ok(())
    }

    async fn unlock_user(&self, _user_id: UserId, _user_key: SymmetricCryptoKey) -> Result<(), ()> {
        self.reach(LockDuring::DriverUnlock).await;
        *guard(&self.0.unlocked) = true;
        Ok(())
    }

    async fn list_users(&self) -> Vec<UserId> {
        vec![user_id()]
    }

    async fn get_vault_url(&self, _user_id: UserId) -> Option<String> {
        None
    }

    async fn suppress_vault_timeout(&self, _user_id: UserId, _duration: Duration) {}

    async fn on_peer_state(&self, _user_id: UserId, _lock_state: PeerLockState) {}

    async fn set_last_manual_lock(&self, _user_id: UserId, _locked_at: u64) {}

    async fn get_last_manual_lock(&self, _user_id: UserId) -> Option<u64> {
        None
    }

    /// Read first when a state is relayed. The sync carries no activity, so nothing reads it
    /// before that.
    async fn get_last_activity(&self, _user_id: UserId) -> Option<u64> {
        self.reach(LockDuring::Relay).await;
        None
    }

    async fn set_last_activity(&self, _user_id: UserId, _active_at: u64) {}

    async fn discover_leader(&self) -> Option<Endpoint> {
        None
    }
}

/// ```text
/// desktop UNLOCKED@1 --> browser relays the unlock
///                        browser LOCKED@now (by the user)
///                        browser must stay LOCKED
/// ```
#[tokio::test]
async fn lock_during_relay_wins() {
    let device = RacingDevice::new(LockDuring::Relay).await;

    device.receive_unlock().await;

    assert!(!device.is_unlocked(), "The older unlock undid the lock");
}

/// The same lock, made while the client is unlocking the vault.
#[tokio::test]
async fn lock_during_driver_unlock_wins() {
    let device = RacingDevice::new(LockDuring::DriverUnlock).await;

    device.receive_unlock().await;

    assert!(!device.is_unlocked(), "The older unlock undid the lock");
}
