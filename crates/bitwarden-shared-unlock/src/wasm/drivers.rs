use bitwarden_core::UserId;
use bitwarden_crypto::SymmetricCryptoKey;
use bitwarden_ipc::{Endpoint, HostId};
use bitwarden_threading::ThreadBoundRunner;
use tsify::serde_wasm_bindgen;
use wasm_bindgen::{JsValue, prelude::wasm_bindgen};
use wasm_bindgen_futures::js_sys;

use crate::{PeerLockState, SharedUnlockDriver};

#[wasm_bindgen(typescript_custom_section)]
const TS_CUSTOM_TYPES: &'static str = r#"
export interface SharedUnlockDriver {
    lock_user(user_id: UserId): Promise<void>;
    unlock_user(user_id: UserId, user_key: SymmetricKey): Promise<void>;
    /**
     * All users logged in to this device, locked or unlocked. Must not include logged-out users:
     * the peer forgets the recorded state of every user missing from this list.
     */
    list_users(): Promise<UserId[]>;
    suppress_vault_timeout(user_id: UserId, suppression_duration: number): Promise<void>;
    get_client_name(): Promise<string>;
    get_desktop_endpoint(): Promise<Endpoint | undefined>;
    get_vault_url(user_id: UserId): Promise<string | undefined>;
    on_peer_state(user_id: UserId, lock_state: PeerLockState): Promise<void>;
    set_last_manual_lock(user_id: UserId, locked_at: number): Promise<void>;
    get_last_manual_lock(user_id: UserId): Promise<number | undefined>;
    get_last_activity(user_id: UserId): Promise<number | undefined>;
    set_last_activity(user_id: UserId, active_at: number): Promise<void>;
}
"#;

#[bitwarden_ffi::wasm_import]
extern "C" {
    /// JavaScript implementation of shared unlock operations used by shared unlock protocol.
    #[wasm_bindgen(js_name = SharedUnlockDriver, typescript_type = "SharedUnlockDriver")]
    pub type RawJsSharedUnlockDriver;

    #[wasm_bindgen(method, catch)]
    async fn lock_user(this: &RawJsSharedUnlockDriver, user_id: UserId) -> Result<(), JsValue>;
    #[wasm_bindgen(method, catch)]
    async fn unlock_user(
        this: &RawJsSharedUnlockDriver,
        user_id: UserId,
        user_key: SymmetricCryptoKey,
    ) -> Result<(), JsValue>;
    #[wasm_bindgen(method, catch)]
    async fn list_users(this: &RawJsSharedUnlockDriver) -> Result<js_sys::Array, JsValue>;

    /// Supress the vault timeout for the given duration (in milliseconds).
    #[wasm_bindgen(method, catch)]
    async fn suppress_vault_timeout(
        this: &RawJsSharedUnlockDriver,
        user_id: UserId,
        suppression_duration: f64,
    ) -> Result<(), JsValue>;

    /// Get the client type of the current device
    #[wasm_bindgen(method, catch)]
    async fn get_client_name(this: &RawJsSharedUnlockDriver) -> Result<JsValue, JsValue>;

    /// Get the desktop endpoint this client shares unlock with.
    #[wasm_bindgen(method, catch)]
    async fn get_desktop_endpoint(this: &RawJsSharedUnlockDriver) -> Result<JsValue, JsValue>;

    /// Get vault URL for the user with the given ID, if available. This is used to verify IPC
    /// message sources.
    #[wasm_bindgen(method, catch)]
    async fn get_vault_url(
        this: &RawJsSharedUnlockDriver,
        user_id: UserId,
    ) -> Result<JsValue, JsValue>;

    /// Report a peer's lock state for a user, as carried by a sync this device accepted.
    #[wasm_bindgen(method, catch)]
    async fn on_peer_state(
        this: &RawJsSharedUnlockDriver,
        user_id: UserId,
        lock_state: PeerLockState,
    ) -> Result<(), JsValue>;

    /// Persist the date (milliseconds since the Unix epoch) of the user's last manual lock.
    #[wasm_bindgen(method, catch)]
    async fn set_last_manual_lock(
        this: &RawJsSharedUnlockDriver,
        user_id: UserId,
        locked_at: f64,
    ) -> Result<(), JsValue>;

    /// Get the persisted date of the user's last manual lock, if any.
    #[wasm_bindgen(method, catch)]
    async fn get_last_manual_lock(
        this: &RawJsSharedUnlockDriver,
        user_id: UserId,
    ) -> Result<JsValue, JsValue>;

    /// Get the date (milliseconds since the Unix epoch) of the user's latest activity, if any.
    #[wasm_bindgen(method, catch)]
    async fn get_last_activity(
        this: &RawJsSharedUnlockDriver,
        user_id: UserId,
    ) -> Result<JsValue, JsValue>;

    /// Record a later activity date reported by a peer.
    #[wasm_bindgen(method, catch)]
    async fn set_last_activity(
        this: &RawJsSharedUnlockDriver,
        user_id: UserId,
        active_at: f64,
    ) -> Result<(), JsValue>;
}

pub(super) struct JsSharedUnlockDriver {
    runner: ThreadBoundRunner<RawJsSharedUnlockDriver>,
}

impl JsSharedUnlockDriver {
    pub(super) fn new(driver: RawJsSharedUnlockDriver) -> Self {
        Self {
            runner: ThreadBoundRunner::new(driver),
        }
    }
}

async fn list_users(driver: &RawJsSharedUnlockDriver) -> Vec<UserId> {
    match driver.list_users().await {
        Ok(array) => array
            .iter()
            .filter_map(|js_value| js_value.as_string())
            .filter_map(|s| s.parse().ok())
            .collect(),
        Err(error) => {
            tracing::error!(?error, "Failed to list users");
            vec![]
        }
    }
}

#[async_trait::async_trait]
impl SharedUnlockDriver for JsSharedUnlockDriver {
    async fn lock_user(&self, user_id: UserId) -> Result<(), ()> {
        self.runner
            .run_in_thread(
                move |driver| async move { driver.lock_user(user_id).await.map_err(|_| ()) },
            )
            .await
            .map_err(|_| ())?
    }

    async fn unlock_user(&self, user_id: UserId, user_key: SymmetricCryptoKey) -> Result<(), ()> {
        self.runner
            .run_in_thread(move |driver| async move {
                driver.unlock_user(user_id, user_key).await.map_err(|_| ())
            })
            .await
            .map_err(|_| ())?
    }

    async fn list_users(&self) -> Vec<UserId> {
        self.runner
            .run_in_thread(move |driver| async move { list_users(&driver).await })
            .await
            .unwrap_or_default()
    }

    async fn get_vault_url(&self, user_id: UserId) -> Option<String> {
        self.runner
            .run_in_thread(move |driver| async move {
                driver
                    .get_vault_url(user_id)
                    .await
                    .ok()
                    .and_then(|js_value| js_value.as_string())
            })
            .await
            .ok()
            .flatten()
    }

    async fn suppress_vault_timeout(
        &self,
        user_id: UserId,
        suppression_duration: std::time::Duration,
    ) {
        let result = self
            .runner
            .run_in_thread(move |driver| async move {
                driver
                    .suppress_vault_timeout(user_id, suppression_duration.as_millis() as f64)
                    .await
            })
            .await;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::error!(
                    ?error,
                    "Failed to suppress vault timeout for user_id: {}",
                    user_id
                )
            }
            Err(error) => {
                tracing::error!(
                    ?error,
                    "Failed to suppress vault timeout for user_id: {}",
                    user_id
                )
            }
        }
    }

    async fn on_peer_state(&self, user_id: UserId, lock_state: PeerLockState) {
        let result = self
            .runner
            .run_in_thread(
                move |driver| async move { driver.on_peer_state(user_id, lock_state).await },
            )
            .await;

        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::error!(?error, %user_id, "Failed to report a peer's lock state")
            }
            Err(error) => {
                tracing::error!(?error, %user_id, "Failed to report a peer's lock state")
            }
        }
    }

    async fn set_last_manual_lock(&self, user_id: UserId, locked_at: u64) {
        let result = self
            .runner
            .run_in_thread(move |driver| async move {
                driver.set_last_manual_lock(user_id, locked_at as f64).await
            })
            .await;

        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::error!(?error, %user_id, "Failed to persist the last manual lock")
            }
            Err(error) => {
                tracing::error!(?error, %user_id, "Failed to persist the last manual lock")
            }
        }
    }

    async fn get_last_manual_lock(&self, user_id: UserId) -> Option<u64> {
        self.runner
            .run_in_thread(move |driver| async move {
                driver
                    .get_last_manual_lock(user_id)
                    .await
                    .ok()
                    .and_then(|js_value| js_value.as_f64())
                    .map(|locked_at| locked_at as u64)
            })
            .await
            .ok()
            .flatten()
    }

    async fn get_last_activity(&self, user_id: UserId) -> Option<u64> {
        self.runner
            .run_in_thread(move |driver| async move {
                driver
                    .get_last_activity(user_id)
                    .await
                    .ok()
                    .and_then(|js_value| js_value.as_f64())
                    // NaN and negative numbers are no activity date.
                    .filter(|active_at| active_at.is_finite() && *active_at >= 0.0)
                    .map(|active_at| active_at as u64)
            })
            .await
            .ok()
            .flatten()
    }

    async fn set_last_activity(&self, user_id: UserId, active_at: u64) {
        let result = self
            .runner
            .run_in_thread(move |driver| async move {
                driver.set_last_activity(user_id, active_at as f64).await
            })
            .await;

        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::error!(?error, %user_id, "Failed to record the last activity")
            }
            Err(error) => {
                tracing::error!(?error, %user_id, "Failed to record the last activity")
            }
        }
    }

    async fn discover_leader(&self) -> Option<Endpoint> {
        self.runner
            .run_in_thread(move |driver| async move {
                let client_name = match driver.get_client_name().await {
                    Ok(name) => name.as_string()?,
                    Err(_) => return None,
                };
                match client_name.as_str() {
                    "web" => Some(Endpoint::BrowserBackground { id: HostId::Own }),
                    "browser" | "cli" => driver
                        .get_desktop_endpoint()
                        .await
                        .ok()
                        .and_then(|endpoint| serde_wasm_bindgen::from_value(endpoint).ok()),
                    _ => None,
                }
            })
            .await
            .ok()
            .flatten()
    }
}
