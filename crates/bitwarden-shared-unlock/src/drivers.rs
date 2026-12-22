//! Drivers that need to be implemented per platform for the shared unlock system.

use bitwarden_core::UserId;
use bitwarden_crypto::SymmetricCryptoKey;

use crate::PeerLockState;

/// Trait that implmeents the device's shared unlock driver. These functions need to be implemented
/// in order to allow the shared unlock system to function.
#[async_trait::async_trait]
pub trait SharedUnlockDriver {
    /// Lock the user with the given ID.
    async fn lock_user(&self, user_id: UserId) -> Result<(), ()>;
    /// Unlock the user with the given ID.
    async fn unlock_user(&self, user_id: UserId, user_key: SymmetricCryptoKey) -> Result<(), ()>;
    /// List all users logged in to this device, locked or unlocked. Logged-out users must not be
    /// included, even if the client still knows their account: the peer forgets the recorded state
    /// of every user missing from this list, so a later login starts with nothing recorded.
    async fn list_users(&self) -> Vec<UserId>;
    /// Get vault_url for the user with the given ID, if available. This is used to verify IPC
    /// message sources
    async fn get_vault_url(&self, user_id: UserId) -> Option<String>;
    /// Suppress the vault timeout for the given user for the specified duration.
    /// Called when a sync is received from this device's leader, keeping the shared session active.
    async fn suppress_vault_timeout(
        &self,
        user_id: UserId,
        suppression_duration: std::time::Duration,
    );
    /// Called when a peer state is reported to the shared unlock system (locked or unlocked).
    /// This can be used when client needs to be informed about establishment of a shared session
    /// with a peer device.
    async fn on_peer_state(&self, user_id: UserId, lock_state: PeerLockState);

    /// Persist the date (milliseconds since the Unix epoch) of the user's last lock, whether made
    /// on this device or applied from a peer. Must survive a process reload, so a lock that was
    /// not synced before the reload still wins against an older unlock held by a peer.
    async fn set_last_manual_lock(&self, user_id: UserId, locked_at: u64);
    /// The date persisted by [`SharedUnlockDriver::set_last_manual_lock`], if any.
    async fn get_last_manual_lock(&self, user_id: UserId) -> Option<u64>;

    /// The date (milliseconds since the Unix epoch) of the user's latest activity on this device,
    /// including activity reported by peers, if any.
    async fn get_last_activity(&self, user_id: UserId) -> Option<u64>;
    /// Records a later activity date reported by a peer.
    async fn set_last_activity(&self, user_id: UserId, active_at: u64);

    /// Discovers the endpoint of the peer above this one in the device hierarchy or none
    /// if this device is at the top of the hierarchy. The local peer disables vault timeout
    /// if it is not at the top of the hierarchy.
    async fn discover_leader(&self) -> Option<bitwarden_ipc::Endpoint>;
}
