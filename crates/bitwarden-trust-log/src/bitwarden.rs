//! The trust log with the keys and signatures of Bitwarden: ML-DSA-44, COSE_Sign1 and SHA-256.

use bitwarden_crypto::{
    CoseKeyBytes, CoseKeyThumbprint, CoseKeyThumbprintExt, CoseSerializable, KeySlotIds, KeyStore,
    KeyStoreContext, PublicKey, SignatureAlgorithm, SignedObject, SigningNamespace, VerifyingKey,
};
use bitwarden_crypto_primitives::sha256;
use ciborium::Value;
use serde_bytes::ByteArray;

use crate::protocol::{HASH_SIZE, InvalidSignatureError, KeyIdentity, Purpose, Suite};
pub use crate::protocol::{KeyAlgorithm, KeyId, SignError, Signer, Thumbprint, log::*};

/// The label of the key id in a COSE_Key.
/// Ref: <https://www.rfc-editor.org/rfc/rfc9052#section-7.1>
const COSE_KEY_ID_LABEL: i64 = 2;

/// The keys and signatures of Bitwarden.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bitwarden;

impl Bitwarden {
    /// ML-DSA-44 signature keys.
    pub const ML_DSA: KeyAlgorithm = KeyAlgorithm(0);
    /// RSA encryption keys.
    pub const RSA: KeyAlgorithm = KeyAlgorithm(1);
}

impl Suite for Bitwarden {
    type VerifyingKey = VerifyingKey;
    type Signature = SignedObject;

    const SIGNATURE_ALGORITHM: KeyAlgorithm = Self::ML_DSA;
    const ENCRYPTION_ALGORITHM: KeyAlgorithm = Self::RSA;

    fn hash(parts: &[&[u8]]) -> [u8; HASH_SIZE] {
        sha256::digest(&parts.concat())
    }

    /// Returns `None` unless the key is an ML-DSA-44 key.
    fn identify(key: &VerifyingKey) -> Option<KeyIdentity> {
        if key.algorithm() != SignatureAlgorithm::MlDsa44 {
            return None;
        }

        Some(KeyIdentity {
            key_id: verifying_key_id(key)?,
            thumbprint: key.thumbprint().ok()?.into(),
        })
    }

    fn encode_key(key: &VerifyingKey) -> Vec<u8> {
        key.to_cose().as_ref().to_vec()
    }

    fn decode_key(bytes: &[u8]) -> Option<VerifyingKey> {
        VerifyingKey::from_cose(&CoseKeyBytes::from(bytes)).ok()
    }

    fn signed_by(signature: &SignedObject) -> Option<KeyId> {
        signature.signed_by_id().ok().map(KeyId::from)
    }

    fn verify(
        key: &VerifyingKey,
        signature: &SignedObject,
        purpose: Purpose,
        digest: &[u8; HASH_SIZE],
    ) -> Result<(), InvalidSignatureError> {
        let signed: ByteArray<HASH_SIZE> = signature
            .verify_and_unwrap(key, &namespace(purpose))
            .map_err(|_| InvalidSignatureError)?;
        if signed.into_array() != *digest {
            return Err(InvalidSignatureError);
        }

        Ok(())
    }
}

/// Reads the key id from the COSE encoding of a verifying key.
fn verifying_key_id(key: &VerifyingKey) -> Option<KeyId> {
    let cose_key: Value = ciborium::from_reader(key.to_cose().as_ref()).ok()?;
    let label = Value::from(COSE_KEY_ID_LABEL);

    let (_, key_id) = cose_key.as_map()?.iter().find(|(key, _)| *key == label)?;
    Some(KeyId::from_bytes(
        key_id.as_bytes()?.as_slice().try_into().ok()?,
    ))
}

fn namespace(purpose: Purpose) -> SigningNamespace {
    match purpose {
        Purpose::TrustLogLink => SigningNamespace::TrustLog,
        Purpose::CentralLogEpoch => SigningNamespace::CentralLogEpoch,
    }
}

impl From<bitwarden_crypto::KeyId> for KeyId {
    fn from(key_id: bitwarden_crypto::KeyId) -> Self {
        Self::from_bytes(key_id.into())
    }
}

impl From<CoseKeyThumbprint> for Thumbprint {
    fn from(thumbprint: CoseKeyThumbprint) -> Self {
        Self::from_bytes(*thumbprint.as_bytes())
    }
}

/// Describes a signature key.
pub fn signature_key(key: &VerifyingKey, scope: KeyScope) -> Result<AddKeyBody, AppendError> {
    AddKeyBody::signature_key::<Bitwarden>(key, scope)
}

/// Describes a public encryption key.
pub fn encryption_key(
    key_id: bitwarden_crypto::KeyId,
    key: &PublicKey,
    scope: KeyScope,
) -> Result<AddKeyBody, AppendError> {
    let thumbprint = key.thumbprint().map_err(|_| AppendError::UnsupportedKey)?;
    let identity = KeyIdentity {
        key_id: key_id.into(),
        thumbprint: thumbprint.into(),
    };

    Ok(AddKeyBody::encryption_key::<Bitwarden>(identity, scope))
}

/// A signing key in an open key store context.
pub struct ContextKey<'a, Ids: KeySlotIds> {
    ctx: &'a KeyStoreContext<'a, Ids>,
    key: Ids::Signing,
}

impl<'a, Ids: KeySlotIds> ContextKey<'a, Ids> {
    /// Creates a view of the key in the slot `key`.
    pub fn new(ctx: &'a KeyStoreContext<'a, Ids>, key: Ids::Signing) -> Self {
        Self { ctx, key }
    }
}

impl<Ids: KeySlotIds> Signer<Bitwarden> for ContextKey<'_, Ids> {
    fn verifying_key(&self) -> Result<VerifyingKey, SignError> {
        self.ctx.get_verifying_key(self.key).map_err(SignError::new)
    }

    fn sign(&self, purpose: Purpose, digest: &[u8; HASH_SIZE]) -> Result<SignedObject, SignError> {
        self.ctx
            .sign(self.key, &ByteArray::new(*digest), &namespace(purpose))
            .map_err(SignError::new)
    }
}

/// A signing key in a key store. Opens a context for each call, so it can be held across an
/// `await`.
///
/// An append fails if the key in the slot is replaced between reading its public key and signing.
pub struct StoreKey<'a, Ids: KeySlotIds> {
    store: &'a KeyStore<Ids>,
    key: Ids::Signing,
}

impl<'a, Ids: KeySlotIds> StoreKey<'a, Ids> {
    /// Creates a view of the key in the slot `key`.
    pub fn new(store: &'a KeyStore<Ids>, key: Ids::Signing) -> Self {
        Self { store, key }
    }
}

impl<Ids: KeySlotIds> Signer<Bitwarden> for StoreKey<'_, Ids> {
    fn verifying_key(&self) -> Result<VerifyingKey, SignError> {
        ContextKey::new(&self.store.context(), self.key).verifying_key()
    }

    fn sign(&self, purpose: Purpose, digest: &[u8; HASH_SIZE]) -> Result<SignedObject, SignError> {
        ContextKey::new(&self.store.context(), self.key).sign(purpose, digest)
    }
}

// The aliases shadow the generic types of the same name from the glob exports.

/// A link as stored and served by the server.
pub type EncodedLink = crate::protocol::log::EncodedLink<Bitwarden>;
/// The verified state of a trust log.
pub type TrustLog = crate::protocol::log::TrustLog<Bitwarden>;
/// Verifies trust logs served by an untrusted server.
pub type Verifier<'a> = crate::protocol::log::Verifier<'a, Bitwarden>;

/// The central log, which shows whether everyone is served the same trust logs.
pub mod central {
    use super::Bitwarden;
    use crate::protocol::central;
    pub use crate::protocol::central::*;

    /// Checks that a central log only grows, and signs its epochs.
    pub type Auditor<St> = central::Auditor<Bitwarden, St>;
    /// The server side of the central log.
    pub type CentralLog = central::CentralLog<Bitwarden>;
    /// What a server shows a client.
    pub type EpochProof = central::EpochProof<Bitwarden>;
    /// The next epoch, with what auditors need to check it.
    pub type Proposal = central::Proposal<Bitwarden>;
    /// A tree in which the parts that do not matter are replaced by their hash.
    pub type PrunedTree = central::PrunedTree<Bitwarden>;
    /// The auditors a party trusts, and how many of them must sign an epoch.
    pub type Quorum = central::Quorum<Bitwarden>;
    /// An epoch with the signatures of auditors.
    pub type SignedEpoch = central::SignedEpoch<Bitwarden>;
}

/// Synchronizes trust logs between a server and local storage.
pub mod sync {
    use super::{ActorId, Bitwarden, central::EntryKey};
    use crate::protocol::sync;
    pub use crate::protocol::sync::*;

    /// The result of an append.
    pub type Appended = sync::Appended<Bitwarden>;
    /// Which central log to compare with, and when to warn.
    pub type CentralPolicy = sync::CentralPolicy<Bitwarden>;
    /// What the driver of a [`Session`] does next.
    pub type Command = sync::Command<Bitwarden>;
    /// What to append.
    pub type Draft = sync::Draft<Bitwarden>;
    /// The result of a [`Command`].
    pub type Event = sync::Event<Bitwarden>;
    /// What the server answers to a [`FetchRequest`].
    pub type Fetched = sync::Fetched<Bitwarden>;
    /// A log as served.
    pub type ServedLog = sync::ServedLog<Bitwarden>;
    /// One pull or append on the log of one actor, without I/O.
    pub type Session = sync::Session<Bitwarden>;
    /// What is stored for one actor.
    pub type StoredLog = sync::StoredLog<Bitwarden>;
    /// A signed link to upload.
    pub type Submission = sync::Submission<Bitwarden>;
    /// Runs [`Session`]s against a server and local storage.
    pub type SyncEngine<R, St> = sync::SyncEngine<Bitwarden, R, St>;
    /// The result of a pull.
    pub type Synced = sync::Synced<Bitwarden>;

    /// Returns the key of a link in the central log.
    pub fn entry_key(actor: ActorId, sequence: u64) -> EntryKey {
        sync::entry_key::<Bitwarden>(actor, sequence)
    }
}
