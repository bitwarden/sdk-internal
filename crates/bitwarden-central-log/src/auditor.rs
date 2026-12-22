use bitwarden_crypto::{CryptoError, KeySlotIds, KeyStore, SignedObject, SigningNamespace};
use chrono::{DateTime, Utc};
use serde_bytes::ByteArray;
use thiserror::Error;
use tokio::sync::Mutex;

use crate::{
    EpochHash, LogId, Proposal, RootHash,
    epoch::{MAX_CLOCK_SKEW, to_timestamp},
    tree::Tree,
};

type Source = Box<dyn std::error::Error + Send + Sync>;

/// The state of an auditor could not be read or written.
#[derive(Debug, Error)]
#[error("The auditor storage failed: {0}")]
pub struct AuditStorageError(#[source] Source);

impl AuditStorageError {
    /// Wraps the error of an implementation.
    pub fn new(source: impl Into<Source>) -> Self {
        Self(source.into())
    }
}

/// An auditor did not sign a proposal.
#[derive(Debug, Error)]
pub enum AuditError {
    /// The proposal is for another central log.
    #[error("The proposal is for another central log")]
    WrongLog,
    /// The auditor already signed another epoch with this number.
    #[error("Epoch {0} contradicts the one that was signed")]
    Fork(u64),
    /// The proposal does not follow the last epoch the auditor checked.
    #[error("Epoch {0} does not follow the last checked epoch")]
    NotNext(u64),
    /// The time of the epoch is not later than that of the epoch before, or lies in the future.
    #[error("Epoch {0} has an invalid time")]
    InvalidTime(u64),
    /// The new tree is not the old tree with the new entries.
    #[error("Epoch {0} does not only add its entries")]
    InvalidTree(u64),
    /// No proposal is as new as the last epoch the auditor signed.
    #[error("The proposals are outdated")]
    Outdated,
    /// The state could not be read or written.
    #[error(transparent)]
    Storage(#[from] AuditStorageError),
    /// The epoch could not be signed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// The last epoch an auditor checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditorState {
    /// The number of the epoch.
    pub number: u64,
    /// The hash of the epoch.
    pub hash: EpochHash,
    /// The root hash of its tree.
    pub root: RootHash,
    /// Its time, in milliseconds since the Unix epoch.
    pub timestamp: u64,
}

/// Durable storage of an auditor. If it is lost or rolled back, the auditor can sign a second
/// version of an epoch.
#[async_trait::async_trait]
pub trait AuditorStorage: Send + Sync {
    /// Returns what was last saved. Returns an error, not `None`, if it cannot be read.
    async fn load(&self) -> Result<Option<AuditorState>, AuditStorageError>;

    /// Replaces the state. Returns only once it is durable.
    ///
    /// Must fail if the stored state is not `previous`, and compare and write in one step. A write
    /// that was cancelled can then not undo a later one.
    async fn replace(
        &self,
        previous: Option<&AuditorState>,
        state: &AuditorState,
    ) -> Result<(), AuditStorageError>;
}

/// Checks that a central log only grows, and signs its epochs.
///
/// It keeps the last root, not the tree. It learns no more about the entries than their hashes.
pub struct Auditor<S> {
    log_id: LogId,
    storage: S,
    lock: Mutex<()>,
}

impl<S: AuditorStorage> Auditor<S> {
    /// Creates an auditor of one central log. Use one auditor per storage.
    pub fn new(log_id: LogId, storage: S) -> Self {
        Self {
            log_id,
            storage,
            lock: Mutex::new(()),
        }
    }

    /// Returns the last epoch the auditor checked.
    pub async fn state(&self) -> Result<Option<AuditorState>, AuditStorageError> {
        self.storage.load().await
    }

    /// Checks every proposal since the last checked epoch, and signs the newest.
    ///
    /// Signs the same epoch again if it is asked to, in case the first signature was lost.
    pub async fn audit<Ids: KeySlotIds>(
        &self,
        proposals: &[Proposal],
        now: DateTime<Utc>,
        key: Ids::Signing,
        store: &KeyStore<Ids>,
    ) -> Result<SignedObject, AuditError> {
        let result = self.check_and_sign(proposals, now, key, store).await;
        if let Err(error) = &result {
            tracing::warn!(%error, "Refused to sign an epoch");
        }
        result
    }

    async fn check_and_sign<Ids: KeySlotIds>(
        &self,
        proposals: &[Proposal],
        now: DateTime<Utc>,
        key: Ids::Signing,
        store: &KeyStore<Ids>,
    ) -> Result<SignedObject, AuditError> {
        let _guard = self.lock.lock().await;

        let saved = self.storage.load().await?;
        let mut state = saved;
        for proposal in proposals {
            state = Some(self.check(state, proposal, now)?);
        }

        let newest = proposals.last().ok_or(AuditError::Outdated)?.epoch.number;
        let state = state
            .filter(|state| state.number == newest)
            .ok_or(AuditError::Outdated)?;

        // Saved before the signature exists, so that a crash cannot lead to a second version.
        if saved != Some(state) {
            self.storage.replace(saved.as_ref(), &state).await?;
        }
        tracing::debug!(number = state.number, root = ?state.root, "Signing epoch");
        let signature = store.context().sign(
            key,
            &ByteArray::new(*state.hash.as_bytes()),
            &SigningNamespace::CentralLogEpoch,
        )?;
        Ok(signature)
    }

    /// Returns the state after the proposal. Skips proposals that were checked before.
    fn check(
        &self,
        state: Option<AuditorState>,
        proposal: &Proposal,
        now: DateTime<Utc>,
    ) -> Result<AuditorState, AuditError> {
        let epoch = &proposal.epoch;
        let number = epoch.number;
        if epoch.log_id != self.log_id {
            return Err(AuditError::WrongLog);
        }

        if let Some(state) = state.filter(|state| number <= state.number) {
            if number == state.number && epoch.hash() != state.hash {
                return Err(AuditError::Fork(number));
            }
            return Ok(state);
        }

        let next = state.map_or(0, |state| state.number + 1);
        let previous = state.map_or(EpochHash::ZERO, |state| state.hash);
        if number != next || epoch.previous != previous {
            return Err(AuditError::NotNext(number));
        }

        // An old time is harmless: clients see that the epoch is old.
        let latest = to_timestamp(now + MAX_CLOCK_SKEW);
        let is_later = state.is_none_or(|state| epoch.timestamp > state.timestamp);
        if !is_later || epoch.timestamp > latest {
            return Err(AuditError::InvalidTime(number));
        }

        let old_root = state.map_or_else(|| Tree::default().root(), |state| state.root);
        let new_root = proposal.proof.root_after(&proposal.entries);
        let is_extended = proposal.proof.root() == old_root && new_root == Ok(epoch.root);
        if !is_extended {
            return Err(AuditError::InvalidTree(number));
        }

        Ok(AuditorState {
            number,
            hash: epoch.hash(),
            root: epoch.root,
            timestamp: epoch.timestamp,
        })
    }
}
