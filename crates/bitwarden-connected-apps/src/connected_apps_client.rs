use std::sync::Arc;

use bitwarden_core::{Client, key_management::SymmetricKeySlotId};
use bitwarden_crypto::{BitwardenLegacyKeyBytes, SymmetricCryptoKey};
use bitwarden_encoding::B64;
use bitwarden_error::bitwarden_error;
use bitwarden_state::repository::{Repository, RepositoryError};
use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    ConnectedApp, ConnectedAppType, ConnectedAppView,
    secrets::{ConnectedAppSecretsV1, SealedConnectedAppSecrets},
};

/// 256-bit pre-shared key, matching the agent-access PSK size.
const PSK_SIZE_BYTES: usize = 32;

/// Error type for connected-app sealing/opening.
#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum ConnectedAppCryptoError {
    /// Sealing or opening the connected-app secrets failed.
    #[error("Connected app secret processing failed: {0}")]
    Secrets(String),
}

/// Result of preparing a new connected app: the record to persist (carrying the sealed PSK) and the
/// plaintext PSK the caller delivers to the agent over the one-time loopback channel. The PSK is
/// Protected Data — it must not be sent to the server or logged.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
pub struct PrepareConnectedAppResult {
    /// The record to POST to `/connected-apps`.
    pub connected_app: ConnectedApp,
    /// The plaintext PSK for the one-time hand-off.
    pub psk: String,
}
bitwarden_ffi::impl_wire_record!(PrepareConnectedAppResult);

#[allow(missing_docs)]
#[bitwarden_ffi::wasm_object]
pub struct ConnectedAppsClient {
    pub(crate) client: Client,
}

#[bitwarden_ffi::wasm_export]
impl ConnectedAppsClient {
    /// Generate a fresh agent-access PSK, seal it under the user key, and return the record to
    /// persist along with the plaintext PSK for the one-time hand-off to the agent.
    pub fn prepare(
        &self,
        r#type: ConnectedAppType,
        partner_client_id: String,
        name: String,
    ) -> Result<PrepareConnectedAppResult, ConnectedAppCryptoError> {
        let (protected_data, psk) = self.seal_new_secret()?;

        let now = Utc::now();
        let connected_app = ConnectedApp {
            id: None,
            r#type,
            partner_client_id,
            name,
            protected_data,
            creation_date: now,
            revision_date: now,
            revoked_date: None,
        };

        Ok(PrepareConnectedAppResult { connected_app, psk })
    }

    /// Decrypt a stored [`ConnectedApp`] into a [`ConnectedAppView`], opening the sealed PSK.
    pub fn decrypt(
        &self,
        connected_app: ConnectedApp,
    ) -> Result<ConnectedAppView, ConnectedAppCryptoError> {
        let psk = {
            let key_store = self.client.internal.get_key_store();
            let mut ctx = key_store.context_mut();
            SealedConnectedAppSecrets::from_opaque_string(&connected_app.protected_data)
                .and_then(|sealed| sealed.unseal(&SymmetricKeySlotId::User, &mut ctx))
                .map_err(|e| ConnectedAppCryptoError::Secrets(e.to_string()))?
                .psk
        };

        Ok(ConnectedAppView {
            id: connected_app.id,
            r#type: connected_app.r#type,
            partner_client_id: connected_app.partner_client_id,
            name: connected_app.name,
            psk,
            creation_date: connected_app.creation_date,
            revision_date: connected_app.revision_date,
            revoked_date: connected_app.revoked_date,
        })
    }

    /// Re-wrap a connected app's sealed secret from the current user key to `new_user_key`, for a
    /// user-key rotation. Only the wrapped content-encryption-key is re-encrypted — the secret
    /// envelope itself is untouched, so the PSK is never exposed. The returned record carries the
    /// re-wrapped `protected_data` to send in the rotation request.
    ///
    /// The client must be unlocked with the *current* (pre-rotation) user key; `new_user_key` is
    /// the encoded bytes of the freshly generated user key. This is the entry point for the
    /// TypeScript-driven (legacy) rotation path, where the SDK does not own the new key.
    pub fn rotate(
        &self,
        connected_app: ConnectedApp,
        new_user_key: Vec<u8>,
    ) -> Result<ConnectedApp, ConnectedAppCryptoError> {
        let protected_data = {
            let new_key =
                SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(new_user_key))
                    .map_err(|e| ConnectedAppCryptoError::Secrets(e.to_string()))?;

            let key_store = self.client.internal.get_key_store();
            let mut ctx = key_store.context_mut();
            let new_slot = ctx.add_local_symmetric_key(new_key);

            SealedConnectedAppSecrets::from_opaque_string(&connected_app.protected_data)
                .and_then(|sealed| sealed.rewrap(&SymmetricKeySlotId::User, &new_slot, &mut ctx))
                .and_then(|rewrapped| rewrapped.to_opaque_string())
                .map_err(|e| ConnectedAppCryptoError::Secrets(e.to_string()))?
        };

        Ok(ConnectedApp {
            protected_data,
            ..connected_app
        })
    }

    /// Seal a caller-provided PSK under the user key, returning the opaque `protected_data` blob to
    /// store server-side. Thin string-in/string-out entry point for clients that keep their own
    /// connected-app model and only delegate the crypto (R9).
    pub fn seal_secret(&self, psk: String) -> Result<String, ConnectedAppCryptoError> {
        let key_store = self.client.internal.get_key_store();
        let mut ctx = key_store.context_mut();
        SealedConnectedAppSecrets::seal(
            ConnectedAppSecretsV1 { psk },
            &SymmetricKeySlotId::User,
            &mut ctx,
        )
        .and_then(|sealed| sealed.to_opaque_string())
        .map_err(|e| ConnectedAppCryptoError::Secrets(e.to_string()))
    }

    /// Open an opaque `protected_data` blob to the plaintext PSK (Protected Data — never log it).
    pub fn unseal_secret(&self, protected_data: String) -> Result<String, ConnectedAppCryptoError> {
        let key_store = self.client.internal.get_key_store();
        let mut ctx = key_store.context_mut();
        SealedConnectedAppSecrets::from_opaque_string(&protected_data)
            .and_then(|sealed| sealed.unseal(&SymmetricKeySlotId::User, &mut ctx))
            .map(|secrets| secrets.psk)
            .map_err(|e| ConnectedAppCryptoError::Secrets(e.to_string()))
    }

    /// Re-wrap an opaque `protected_data` blob from the current user key to `new_user_key`, for
    /// key rotation. Only the wrapped content-encryption-key is re-encrypted; the PSK is never
    /// exposed. The client must be unlocked with the current (pre-rotation) user key.
    pub fn rewrap_secret(
        &self,
        protected_data: String,
        new_user_key: Vec<u8>,
    ) -> Result<String, ConnectedAppCryptoError> {
        let new_key = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(new_user_key))
            .map_err(|e| ConnectedAppCryptoError::Secrets(e.to_string()))?;

        let key_store = self.client.internal.get_key_store();
        let mut ctx = key_store.context_mut();
        let new_slot = ctx.add_local_symmetric_key(new_key);

        SealedConnectedAppSecrets::from_opaque_string(&protected_data)
            .and_then(|sealed| sealed.rewrap(&SymmetricKeySlotId::User, &new_slot, &mut ctx))
            .and_then(|rewrapped| rewrapped.to_opaque_string())
            .map_err(|e| ConnectedAppCryptoError::Secrets(e.to_string()))
    }
}

impl ConnectedAppsClient {
    fn new(client: Client) -> Self {
        Self { client }
    }

    /// Generate a fresh 256-bit PSK, seal it under the user key, and return the opaque
    /// `protected_data` blob to store server-side together with the plaintext PSK for hand-off.
    pub(crate) fn seal_new_secret(&self) -> Result<(String, String), ConnectedAppCryptoError> {
        // 32 random bytes, base64 — the existing PSK wire format.
        let mut psk_bytes = [0u8; PSK_SIZE_BYTES];
        bitwarden_random::rng().fill_bytes(&mut psk_bytes);
        let psk = B64::from(psk_bytes.as_slice()).to_string();

        let protected_data = {
            let key_store = self.client.internal.get_key_store();
            let mut ctx = key_store.context_mut();
            SealedConnectedAppSecrets::seal(
                ConnectedAppSecretsV1 { psk: psk.clone() },
                &SymmetricKeySlotId::User,
                &mut ctx,
            )
            .and_then(|sealed| sealed.to_opaque_string())
            .map_err(|e| ConnectedAppCryptoError::Secrets(e.to_string()))?
        };

        Ok((protected_data, psk))
    }

    pub(crate) fn get_repository(
        &self,
    ) -> Result<Arc<dyn Repository<ConnectedApp>>, RepositoryError> {
        Ok(self.client.platform().state().get::<ConnectedApp>()?)
    }
}

/// Extension trait exposing the connected-apps client on [`Client`].
pub trait ConnectedAppsClientExt {
    /// Access the connected-apps client.
    fn connected_apps(&self) -> ConnectedAppsClient;
}

impl ConnectedAppsClientExt for Client {
    fn connected_apps(&self) -> ConnectedAppsClient {
        ConnectedAppsClient::new(self.clone())
    }
}
