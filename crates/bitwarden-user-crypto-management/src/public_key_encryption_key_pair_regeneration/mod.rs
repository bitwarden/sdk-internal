//! Detect and fix corrupt or missing public key encryption key pairs for V1 encryption users.
//!
//! A user may have a corrupt private key that prevents key rotation or V2 encryption upgrade.
//! This module checks whether the user's public key encryption key pair needs regeneration, and if
//! so, generates a new key pair and submits it to the server via
//! `POST /accounts/key-management/regenerate-keys`.

mod regenerate;
mod should_regenerate;

use bitwarden_core::key_management::account_cryptographic_state::WrappedAccountCryptographicState;
use bitwarden_error::bitwarden_error;
use bitwarden_vault::Cipher;
use thiserror::Error;

use self::{
    regenerate::internal_regenerate_public_key_encryption_key_pair,
    should_regenerate::{
        internal_should_regenerate_public_key_encryption_key_pair,
        internal_should_regenerate_public_key_encryption_key_pair_with_ciphers,
    },
};
use crate::UserCryptoManagementClient;

#[derive(Debug, Error)]
#[bitwarden_error(flat)]
pub enum KeyPairRegenerationError {
    #[error("User key is not available in key store")]
    UserKeyNotAvailable,
    #[error("API call failed during key pair regeneration")]
    Api,
    #[error("Cryptographic error during key pair regeneration")]
    Crypto,
}

#[bitwarden_ffi::wasm_export]
impl UserCryptoManagementClient {
    /// Checks whether the user's public key encryption key pair needs regeneration, and if so,
    /// generates a new key pair and submits it to the server.
    ///
    /// If regeneration is performed, the updated [`WrappedAccountCryptographicState`] is
    /// persisted via the state bridge (when registered).
    ///
    /// Requires the client to be unlocked so the current user key is available in memory.
    /// Only applicable to V1 encryption accounts.
    pub async fn regenerate_public_key_encryption_key_pair_if_needed(
        &self,
    ) -> Result<bool, KeyPairRegenerationError> {
        let key_store = self.client.internal.get_key_store();
        let api_client = &self.client.internal.get_api_configurations().api_client;
        let should_regenerate =
            internal_should_regenerate_public_key_encryption_key_pair(key_store, api_client)
                .await?;
        if !should_regenerate {
            return Ok(false);
        }

        internal_regenerate_public_key_encryption_key_pair(key_store, api_client).await?;

        let state_bridge = self.client.km_state_bridge();
        if state_bridge.is_bridge_registered() {
            let state = {
                let ctx = key_store.context();
                WrappedAccountCryptographicState::get_from_key_store(&ctx)
                    .map_err(|_| KeyPairRegenerationError::Crypto)?
            };
            state_bridge.set_account_cryptographic_state(&state).await;
        }

        Ok(true)
    }

    /// Checks whether the user's public key encryption key pair needs regeneration.
    ///
    /// Returns `true` if the key pair is missing, corrupt, or doesn't match the public key on
    /// the server. Returns `false` if the key pair is valid or if regeneration is not applicable
    /// (e.g., user key not available, V2 encryption account).
    pub async fn should_regenerate_public_key_encryption_key_pair(
        &self,
    ) -> Result<bool, KeyPairRegenerationError> {
        let key_store = self.client.internal.get_key_store();
        let api_client = &self.client.internal.get_api_configurations().api_client;
        internal_should_regenerate_public_key_encryption_key_pair(key_store, api_client).await
    }

    /// Variant of [`Self::should_regenerate_public_key_encryption_key_pair`] that accepts
    /// pre-fetched ciphers instead of fetching them from the API.
    pub(crate) async fn should_regenerate_public_key_encryption_key_pair_with_ciphers(
        &self,
        ciphers: &[Cipher],
    ) -> Result<bool, KeyPairRegenerationError> {
        let key_store = self.client.internal.get_key_store();
        let api_client = &self.client.internal.get_api_configurations().api_client;
        internal_should_regenerate_public_key_encryption_key_pair_with_ciphers(
            key_store, api_client, ciphers,
        )
        .await
    }

    /// Variant of [`Self::regenerate_public_key_encryption_key_pair_if_needed`] that accepts
    /// pre-fetched ciphers instead of fetching them from the API.
    ///
    /// Returns `None` if no regeneration was needed, or the updated
    /// [`WrappedAccountCryptographicState`] read from the key store after regeneration.
    pub(crate) async fn regenerate_public_key_encryption_key_pair_if_needed_with_ciphers(
        &self,
        ciphers: &[Cipher],
    ) -> Result<Option<WrappedAccountCryptographicState>, KeyPairRegenerationError> {
        let key_store = self.client.internal.get_key_store();
        let api_client = &self.client.internal.get_api_configurations().api_client;
        let should_regenerate =
            internal_should_regenerate_public_key_encryption_key_pair_with_ciphers(
                key_store, api_client, ciphers,
            )
            .await?;
        if !should_regenerate {
            return Ok(None);
        }

        internal_regenerate_public_key_encryption_key_pair(key_store, api_client).await?;

        let ctx = key_store.context();
        let state = WrappedAccountCryptographicState::get_from_key_store(&ctx)
            .map_err(|_| KeyPairRegenerationError::Crypto)?;
        Ok(Some(state))
    }
}
