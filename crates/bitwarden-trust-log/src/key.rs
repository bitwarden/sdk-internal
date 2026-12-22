use bitwarden_crypto::{CoseKeyThumbprint, KeyId};
use serde::{Deserialize, Serialize};

use crate::encoding::int_enum;

/// What a key is used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum KeyType {
    /// Encrypts data to the actor.
    PublicKeyEncryption,
    /// Signs on behalf of the actor.
    Signature,
}

int_enum!(KeyType { PublicKeyEncryption = 0, Signature = 1 });

/// The algorithm of a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum KeyAlgorithm {
    /// ML-DSA-44 signatures.
    MlDsa,
    /// RSA public key encryption.
    Rsa,
}

int_enum!(KeyAlgorithm { MlDsa = 0, Rsa = 1 });

/// Limits where a key may be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum KeyScope {
    /// General use. Only signature keys of this scope may sign trust log links.
    Default,
    /// Joining an organization through an invite link.
    InviteLink,
}

int_enum!(KeyScope { Default = 0, InviteLink = 1 });

/// Why a key was revoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum RevocationReason {
    /// The key was replaced.
    Rotation,
    /// The key is known to someone other than the actor.
    Compromise,
}

int_enum!(RevocationReason { Rotation = 0, Compromise = 1 });

/// A key recorded on a trust log.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyState {
    /// The id of the key.
    pub key_id: KeyId,
    /// The thumbprint of the public key.
    pub thumbprint: CoseKeyThumbprint,
    /// What the key is used for.
    pub key_type: KeyType,
    /// The algorithm of the key.
    pub algorithm: KeyAlgorithm,
    /// Where the key may be used.
    pub scope: KeyScope,
    /// The sequence number of the link that added the key.
    pub added_at_sequence: u64,
    /// The sequence number and reason of the revocation. `None` while the key is valid.
    pub revoked: Option<(u64, RevocationReason)>,
}

impl KeyState {
    /// Returns whether the key is valid right after the link at `sequence` was applied.
    pub(crate) fn is_valid_at(&self, sequence: u64) -> bool {
        self.added_at_sequence <= sequence
            && self
                .revoked
                .is_none_or(|(revoked_at, _)| sequence < revoked_at)
    }
}
