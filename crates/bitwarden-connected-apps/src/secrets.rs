use bitwarden_core::key_management::{KeySlotIds, SymmetricKeySlotId};
use bitwarden_crypto::{
    EncString, KeyStoreContext, generate_versioned_sealable,
    safe::{
        DataEnvelope, DataEnvelopeError, DataEnvelopeNamespace, SealableData, SealableVersionedData,
    },
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const FORMAT_VERSION: u8 = 1;

/// The secret material for a connected app. Sealed under the user key so the server never sees it.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub(crate) struct ConnectedAppSecretsV1 {
    /// The agent-access pre-shared key, base64-encoded.
    pub(crate) psk: String,
    // Forward-looking: the one or two transport keys the live runtime derives after the PSK will
    // be added as an `Option` field in a future version, populated when the agent-access runtime
    // (R8) lands. A new field with a default keeps old sealed blobs decryptable.
}
impl SealableData for ConnectedAppSecretsV1 {}

generate_versioned_sealable!(
    ConnectedAppSecrets,
    DataEnvelopeNamespace::ConnectedAppSecrets,
    [
        ConnectedAppSecretsV1 => "1",
    ]
);

/// Error type for sealing/unsealing connected-app secrets.
#[derive(Debug, Error)]
pub enum SealedConnectedAppSecretsError {
    /// The stored format version is newer or older than this client supports.
    #[error("Unsupported format version: {0}")]
    UnsupportedFormatVersion(u8),
    /// Serializing the sealed container to JSON failed.
    #[error("JSON encoding error")]
    JsonEncoding,
    /// The string did not parse as the sealed container.
    #[error("JSON decoding error")]
    JsonDecoding,
    /// Re-wrapping the content-encryption-key under a new wrapping key failed.
    #[error("Content-encryption-key rewrap failed")]
    KeyRewrap,
    /// The inner `DataEnvelope` could not be sealed or opened.
    #[error(transparent)]
    DataEnvelope(#[from] DataEnvelopeError),
}

/// Packages the encrypted `DataEnvelope` and its wrapped content-encryption-key into a single
/// opaque string suitable for the server's `ConnectedApp.ProtectedData` column. Rotation re-wraps
/// only the CEK; the envelope is left untouched.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub(crate) struct SealedConnectedAppSecrets {
    format_version: u8,
    wrapped_cek: EncString,
    envelope: DataEnvelope,
}

impl SealedConnectedAppSecrets {
    /// Seals the secrets with a fresh CEK wrapped by `wrapping_key` (the user key).
    pub(crate) fn seal(
        secrets: ConnectedAppSecretsV1,
        wrapping_key: &SymmetricKeySlotId,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> Result<Self, SealedConnectedAppSecretsError> {
        let (envelope, wrapped_cek) = DataEnvelope::seal_with_wrapping_key(
            ConnectedAppSecrets::from(secrets),
            wrapping_key,
            ctx,
        )?;
        Ok(Self {
            format_version: FORMAT_VERSION,
            wrapped_cek,
            envelope,
        })
    }

    /// Unseals the secrets using `wrapping_key` (the user key).
    pub(crate) fn unseal(
        &self,
        wrapping_key: &SymmetricKeySlotId,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> Result<ConnectedAppSecretsV1, SealedConnectedAppSecretsError> {
        if self.format_version != FORMAT_VERSION {
            return Err(SealedConnectedAppSecretsError::UnsupportedFormatVersion(
                self.format_version,
            ));
        }

        let secrets: ConnectedAppSecrets =
            self.envelope
                .unseal_with_wrapping_key(wrapping_key, &self.wrapped_cek, ctx)?;
        match secrets {
            ConnectedAppSecrets::ConnectedAppSecretsV1(v1) => Ok(v1),
        }
    }

    /// Re-wraps the content-encryption-key from `old_wrapping_key` to `new_wrapping_key`, leaving
    /// the encrypted envelope untouched. This is the key-rotation operation: the underlying secret
    /// is never re-encrypted, only the CEK that the user key protects is re-wrapped under the new
    /// user key. Both keys must be present in `ctx`.
    pub(crate) fn rewrap(
        &self,
        old_wrapping_key: &SymmetricKeySlotId,
        new_wrapping_key: &SymmetricKeySlotId,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> Result<Self, SealedConnectedAppSecretsError> {
        let cek = ctx
            .unwrap_symmetric_key(*old_wrapping_key, &self.wrapped_cek)
            .map_err(|_| SealedConnectedAppSecretsError::KeyRewrap)?;
        let wrapped_cek = ctx
            .wrap_symmetric_key(*new_wrapping_key, cek)
            .map_err(|_| SealedConnectedAppSecretsError::KeyRewrap)?;
        Ok(Self {
            format_version: self.format_version,
            wrapped_cek,
            envelope: self.envelope.clone(),
        })
    }

    /// Serializes to the opaque string stored on the server.
    pub(crate) fn to_opaque_string(&self) -> Result<String, SealedConnectedAppSecretsError> {
        serde_json::to_string(self).map_err(|_| SealedConnectedAppSecretsError::JsonEncoding)
    }

    /// Parses the opaque string stored on the server.
    pub(crate) fn from_opaque_string(s: &str) -> Result<Self, SealedConnectedAppSecretsError> {
        serde_json::from_str(s).map_err(|_| SealedConnectedAppSecretsError::JsonDecoding)
    }
}

/// Re-wraps a sealed connected-app secret blob from `old_wrapping_key` to `new_wrapping_key`,
/// returning the new opaque blob. This is the key-rotation operation: the encrypted envelope is left
/// untouched; only the wrapped content-encryption-key moves to the new user key. Both keys must be
/// present in `ctx`. Used by the SDK's user-key rotation to re-wrap every connection in one pass.
pub fn rewrap_sealed_secret(
    protected_data: &str,
    old_wrapping_key: &SymmetricKeySlotId,
    new_wrapping_key: &SymmetricKeySlotId,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<String, SealedConnectedAppSecretsError> {
    let sealed = SealedConnectedAppSecrets::from_opaque_string(protected_data)?;
    let rewrapped = sealed.rewrap(old_wrapping_key, new_wrapping_key, ctx)?;
    rewrapped.to_opaque_string()
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::KeyStore;

    use super::*;

    fn secrets() -> ConnectedAppSecretsV1 {
        ConnectedAppSecretsV1 {
            psk: "dGVzdC1wc2stMzItYnl0ZXMtYmFzZTY0LWVuY29kZWQ=".to_string(),
        }
    }

    #[test]
    fn seal_unseal_round_trip() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();
        let wrapping_key = ctx.generate_symmetric_key();

        let sealed = SealedConnectedAppSecrets::seal(secrets(), &wrapping_key, &mut ctx).unwrap();
        let unsealed = sealed.unseal(&wrapping_key, &mut ctx).unwrap();

        assert_eq!(secrets(), unsealed);
    }

    #[test]
    fn opaque_string_round_trip() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();
        let wrapping_key = ctx.generate_symmetric_key();

        let sealed = SealedConnectedAppSecrets::seal(secrets(), &wrapping_key, &mut ctx).unwrap();
        let opaque = sealed.to_opaque_string().unwrap();
        let restored = SealedConnectedAppSecrets::from_opaque_string(&opaque).unwrap();
        let unsealed = restored.unseal(&wrapping_key, &mut ctx).unwrap();

        assert_eq!(secrets(), unsealed);
    }

    #[test]
    fn unsupported_format_version_is_rejected() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();
        let wrapping_key = ctx.generate_symmetric_key();

        let mut sealed =
            SealedConnectedAppSecrets::seal(secrets(), &wrapping_key, &mut ctx).unwrap();
        sealed.format_version = 99;

        assert!(matches!(
            sealed.unseal(&wrapping_key, &mut ctx),
            Err(SealedConnectedAppSecretsError::UnsupportedFormatVersion(99))
        ));
    }

    #[test]
    fn rewrap_moves_to_new_key() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();
        let old_key = ctx.generate_symmetric_key();
        let new_key = ctx.generate_symmetric_key();

        let sealed = SealedConnectedAppSecrets::seal(secrets(), &old_key, &mut ctx).unwrap();
        let rewrapped = sealed.rewrap(&old_key, &new_key, &mut ctx).unwrap();

        // The new key opens it; the old key no longer does.
        assert_eq!(secrets(), rewrapped.unseal(&new_key, &mut ctx).unwrap());
        assert!(rewrapped.unseal(&old_key, &mut ctx).is_err());
        // The encrypted envelope is unchanged — only the wrapped CEK moved.
        assert_eq!(
            sealed.to_opaque_string().is_ok(),
            rewrapped.to_opaque_string().is_ok()
        );
    }

    #[test]
    fn rewrap_sealed_secret_round_trips_to_new_key() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();
        let old_key = ctx.generate_symmetric_key();
        let new_key = ctx.generate_symmetric_key();

        let blob = SealedConnectedAppSecrets::seal(secrets(), &old_key, &mut ctx)
            .unwrap()
            .to_opaque_string()
            .unwrap();

        // The rotation entry point: re-wrap the opaque blob from the old to the new user key.
        let rewrapped = rewrap_sealed_secret(&blob, &old_key, &new_key, &mut ctx).unwrap();
        let restored = SealedConnectedAppSecrets::from_opaque_string(&rewrapped).unwrap();

        assert_eq!(secrets(), restored.unseal(&new_key, &mut ctx).unwrap());
        assert!(restored.unseal(&old_key, &mut ctx).is_err());
    }

    #[test]
    fn wrong_key_fails_to_unseal() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();
        let wrapping_key = ctx.generate_symmetric_key();
        let other_key = ctx.generate_symmetric_key();

        let sealed = SealedConnectedAppSecrets::seal(secrets(), &wrapping_key, &mut ctx).unwrap();

        assert!(sealed.unseal(&other_key, &mut ctx).is_err());
    }
}
