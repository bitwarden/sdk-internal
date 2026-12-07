#![doc = include_str!("../README.md")]

bitwarden_commercial_marker::commercial_crate!();

mod policy;
mod rotation_config;
mod target_system;
#[cfg(test)]
mod test_support;

use bitwarden_crypto::{
    KeySlotIds, KeyStoreContext,
    compat::LegacyCompatSymmetricKeyEnvelope,
    safe::{
        DataEnvelope, DataEnvelopeError, SealableVersionedData, SymmetricKeyEnvelopeError,
        SymmetricKeyEnvelopeNamespace,
    },
};
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;
pub use policy::{
    GENERATOR_MAX_LENGTH, GENERATOR_MIN_LENGTH, PasswordPolicyError, SealedPasswordPolicy,
};
pub use rotation_config::{RotationConfigSealedV1, seal_rotation_config, unseal_rotation_config};
pub use target_system::{
    SealedTargetSystemKind, SealedTargetSystemMethod, TargetSystemSealedV1, seal_target_system,
    unseal_target_system,
};

/// Output of sealing. The server stores the two halves as separate fields so org-key rotation only
/// re-wraps `wrapped_key`.
#[derive(Debug, Clone)]
pub struct Sealed {
    /// Sent as `sealedData`.
    pub envelope: DataEnvelope,
    /// Sent as `wrappedKey`. The content-encryption key of `envelope`, sealed with the organization
    /// key.
    pub wrapped_key: LegacyCompatSymmetricKeyEnvelope,
}

/// Errors from sealing and unsealing PAM data.
#[derive(Debug, Error)]
pub enum SealedError {
    /// The data envelope could not be sealed or opened.
    #[error(transparent)]
    DataEnvelope(#[from] DataEnvelopeError),
    /// The content-encryption key could not be sealed or unsealed.
    #[error(transparent)]
    SymmetricKeyEnvelope(#[from] SymmetricKeyEnvelopeError),
}

const CEK_NAMESPACE: SymmetricKeyEnvelopeNamespace = SymmetricKeyEnvelopeNamespace::PamSealedDataCek;

/// Seals `data` under a fresh content-encryption key, and seals that key with `org_key`.
fn seal<Ids: KeySlotIds, T: Serialize + SealableVersionedData>(
    data: T,
    org_key: &Ids::Symmetric,
    ctx: &mut KeyStoreContext<Ids>,
) -> Result<Sealed, SealedError> {
    let (envelope, cek) = DataEnvelope::seal(data, ctx)?;
    let wrapped_key =
        LegacyCompatSymmetricKeyEnvelope::seal_legacy(cek, *org_key, CEK_NAMESPACE, ctx)?;
    Ok(Sealed {
        envelope,
        wrapped_key,
    })
}

/// Unseals the output of [`seal`].
fn unseal<Ids: KeySlotIds, T: DeserializeOwned + SealableVersionedData>(
    envelope: &DataEnvelope,
    wrapped_key: &LegacyCompatSymmetricKeyEnvelope,
    org_key: &Ids::Symmetric,
    ctx: &mut KeyStoreContext<Ids>,
) -> Result<T, SealedError> {
    let cek = wrapped_key.unseal(*org_key, CEK_NAMESPACE, ctx)?;
    Ok(envelope.unseal(cek, ctx)?)
}
