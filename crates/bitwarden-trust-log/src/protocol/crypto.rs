use std::fmt::Debug;

use thiserror::Error;

use super::bytes::{HASH_SIZE, bytes_type};

pub(crate) const KEY_ID_SIZE: usize = 16;

/// The cryptography of a trust log.
pub trait Suite: Clone + Debug + PartialEq + Send + Sync + 'static {
    /// A public signature key.
    type VerifyingKey: Debug + Send + Sync;
    /// A signature over a digest.
    type Signature: Clone + Debug + PartialEq + Send + Sync;

    /// The algorithm of [`Suite::VerifyingKey`], as written to `add_key` messages.
    const SIGNATURE_ALGORITHM: KeyAlgorithm;
    /// The algorithm of encryption keys, as written to `add_key` messages.
    const ENCRYPTION_ALGORITHM: KeyAlgorithm;

    /// Hashes the concatenation of `parts`. Must be collision resistant.
    fn hash(parts: &[&[u8]]) -> [u8; HASH_SIZE];

    /// Returns how a log refers to the key. `None` if the key cannot sign trust logs.
    ///
    /// The thumbprint must be collision resistant and cover the key material.
    fn identify(key: &Self::VerifyingKey) -> Option<KeyIdentity>;

    /// Encodes a key for the server.
    fn encode_key(key: &Self::VerifyingKey) -> Vec<u8>;

    /// Decodes a key. Returns `None` if the bytes are malformed. A key has the same identity after
    /// it is encoded and decoded.
    fn decode_key(bytes: &[u8]) -> Option<Self::VerifyingKey>;

    /// Returns the id of the key that claims to have made the signature. It is not verified.
    ///
    /// For signatures of [`Signer::sign`], this is the id from [`Suite::identify`].
    fn signed_by(signature: &Self::Signature) -> Option<KeyId>;

    /// Verifies that the holder of `key` signed `digest` for `purpose`.
    fn verify(
        key: &Self::VerifyingKey,
        signature: &Self::Signature,
        purpose: Purpose,
        digest: &[u8; HASH_SIZE],
    ) -> Result<(), InvalidSignatureError>;
}

/// A view of a signing key. The key itself stays where it is. Both functions use the same key.
pub trait Signer<S: Suite> {
    /// Returns the public key.
    fn verifying_key(&self) -> Result<S::VerifyingKey, SignError>;

    /// Signs `digest`. The signature is not valid for another purpose.
    fn sign(&self, purpose: Purpose, digest: &[u8; HASH_SIZE]) -> Result<S::Signature, SignError>;
}

/// What a signature is made for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// The digest is the hash of an outer link.
    TrustLogLink,
    /// The digest is the hash of an epoch of the central log.
    CentralLogEpoch,
}

bytes_type!(
    /// Identifies a key.
    pub KeyId,
    KEY_ID_SIZE
);
bytes_type!(
    /// A hash of a public key.
    pub Thumbprint,
    HASH_SIZE
);

/// The algorithm of a key. The suite defines the values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyAlgorithm(pub u8);

/// How a log refers to a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyIdentity {
    /// The id of the key.
    pub key_id: KeyId,
    /// The thumbprint of the public key.
    pub thumbprint: Thumbprint,
}

/// The signature is not valid for the key, purpose and digest.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("The signature is not valid")]
pub struct InvalidSignatureError;

type Source = Box<dyn std::error::Error + Send + Sync>;

/// A signing key could not be used.
#[derive(Debug, Error)]
#[error("The signing key could not be used: {0}")]
pub struct SignError(#[source] Source);

impl SignError {
    /// Wraps the error of an implementation.
    pub fn new(source: impl Into<Source>) -> Self {
        Self(source.into())
    }
}
