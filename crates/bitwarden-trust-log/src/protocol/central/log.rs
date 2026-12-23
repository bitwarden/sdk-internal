use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use thiserror::Error;

use super::{
    EntryKey, EntryValue, Epoch, EpochHash, EpochProof, LogId, Lookup, PrunedTree, Quorum,
    SignedEpoch, epoch::to_timestamp, tree::Tree,
};
use crate::protocol::Suite;

/// An entry was not added.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum InsertError {
    /// The key has an entry, which cannot be changed.
    #[error("The key already has an entry")]
    Exists,
}

/// A signature was not accepted.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SubmitError {
    /// The signature is not one of a further auditor over the proposed or the published epoch.
    #[error("The signature is not valid for the current epoch")]
    InvalidSignature,
}

/// How far a proposal is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// The epoch needs this many more signatures.
    Waiting(usize),
    /// The epoch is published.
    Published,
}

/// The next epoch, with what auditors need to check it.
#[derive(Clone, Debug)]
pub struct Proposal<S: Suite> {
    /// The epoch.
    pub epoch: Epoch,
    /// The entries it adds.
    pub entries: Vec<(EntryKey, EntryValue)>,
    /// The part of the previous tree in which the entries are added.
    pub proof: PrunedTree<S>,
}

/// The state of an epoch: the epoch, its signatures, who made them, and its tree.
#[derive(Clone, Debug)]
struct Version<S: Suite> {
    signed: SignedEpoch<S>,
    signers: BTreeSet<usize>,
    tree: Tree<S>,
}

impl<S: Suite> Version<S> {
    /// Adds the signature. Returns whether it is one of a further auditor.
    fn add(&mut self, signature: &S::Signature, quorum: &Quorum<S>) -> bool {
        let signer = quorum.signer(&self.signed.epoch, signature, &self.signers);
        let Some(signer) = signer else {
            return false;
        };

        self.signers.insert(signer);
        self.signed.signatures.push(signature.clone());
        true
    }
}

/// The server side of the central log. Everything is kept in memory.
///
/// ```text
///  insert --> queue --propose--> proposed --add_signature--> published --prove--> clients
///                                   |  ^
///                                   v  |
///                                 auditors
/// ```
#[derive(Clone, Debug)]
pub struct CentralLog<S: Suite> {
    log_id: LogId,
    quorum: Quorum<S>,
    queue: BTreeMap<EntryKey, EntryValue>,
    proposed: Option<Version<S>>,
    published: Option<Version<S>>,
    history: Vec<Proposal<S>>,
}

impl<S: Suite> CentralLog<S> {
    /// Creates an empty log.
    pub fn new(log_id: LogId, quorum: Quorum<S>) -> Self {
        Self {
            log_id,
            quorum,
            queue: BTreeMap::new(),
            proposed: None,
            published: None,
            history: Vec::new(),
        }
    }

    /// Queues an entry for the next proposal.
    pub fn insert(&mut self, key: EntryKey, value: EntryValue) -> Result<(), InsertError> {
        let newest = self.proposed.as_ref().or(self.published.as_ref());
        let is_in_tree = newest.is_some_and(|version| version.tree.get(&key) != Lookup::Absent);
        if is_in_tree || self.queue.contains_key(&key) {
            return Err(InsertError::Exists);
        }

        self.queue.insert(key, value);
        Ok(())
    }

    /// Returns the epoch that needs signatures. Creates it from the queued entries if there is
    /// none.
    ///
    /// Some auditors may have signed it already, and they do not sign another one with the same
    /// number. So it stays the same until it is published.
    pub fn propose(&mut self, now: DateTime<Utc>) -> &Proposal<S> {
        if self.proposed.is_none() {
            self.create_proposal(now);
        }

        self.history
            .last()
            .expect("A proposal is added to the history when it is created")
    }

    /// Drops the proposal, and queues its entries again. For a proposal that auditors refuse
    /// because it was created with a wrong clock.
    ///
    /// Auditors that signed it sign no other epoch with its number. If too many did, no further
    /// epoch can be published.
    pub fn withdraw(&mut self) {
        if self.proposed.take().is_none() {
            return;
        }

        if let Some(proposal) = self.history.pop() {
            self.queue.extend(proposal.entries);
        }
    }

    /// Moves the queued entries into the epoch after the published one.
    fn create_proposal(&mut self, now: DateTime<Utc>) {
        let (last, old_tree) = match &self.published {
            Some(version) => (Some(version.signed.epoch), version.tree.clone()),
            None => (None, Tree::default()),
        };

        let entries: Vec<_> = std::mem::take(&mut self.queue).into_iter().collect();
        let keys: Vec<EntryKey> = entries.iter().map(|(key, _)| *key).collect();
        let proof = PrunedTree::new(&old_tree, &keys);

        let mut tree = old_tree;
        for (key, value) in &entries {
            tree.insert(*key, *value)
                .expect("Entries in the tree are not queued");
        }

        let now = to_timestamp(now);
        let epoch = Epoch {
            log_id: self.log_id,
            number: last.map_or(0, |last| last.number + 1),
            previous: last.map_or(EpochHash::ZERO, |last| last.hash::<S>()),
            root: tree.root(),
            timestamp: last.map_or(now, |last| now.max(last.timestamp + 1)),
        };
        self.proposed = Some(Version {
            signed: SignedEpoch {
                epoch,
                signatures: Vec::new(),
            },
            signers: BTreeSet::new(),
            tree,
        });
        self.history.push(Proposal {
            epoch,
            entries,
            proof,
        });
    }

    /// Adds the signature of an auditor. Publishes the proposed epoch once there are enough.
    /// Signatures for the published epoch are added to it.
    pub fn add_signature(&mut self, signature: S::Signature) -> Result<Progress, SubmitError> {
        if let Some(version) = &mut self.published
            && version.add(&signature, &self.quorum)
        {
            return Ok(Progress::Published);
        }

        let version = self
            .proposed
            .as_mut()
            .ok_or(SubmitError::InvalidSignature)?;
        if !version.add(&signature, &self.quorum) {
            return Err(SubmitError::InvalidSignature);
        }

        let missing = self
            .quorum
            .threshold()
            .saturating_sub(version.signers.len());
        if missing > 0 {
            return Ok(Progress::Waiting(missing));
        }

        self.published = self.proposed.take();
        Ok(Progress::Published)
    }

    /// Returns the proposals from epoch `number` on, for an auditor that missed some.
    pub fn proposals_from(&self, number: u64) -> &[Proposal<S>] {
        let start = usize::try_from(number).unwrap_or(usize::MAX);
        self.history.get(start..).unwrap_or_default()
    }

    /// Returns the last published epoch.
    pub fn published(&self) -> Option<&SignedEpoch<S>> {
        self.published.as_ref().map(|version| &version.signed)
    }

    /// Proves for the last published epoch which of `keys` have an entry, and with which value.
    /// Returns `None` if no epoch is published yet.
    pub fn prove(&self, keys: &[EntryKey]) -> Option<EpochProof<S>> {
        let version = self.published.as_ref()?;

        Some(EpochProof {
            epoch: version.signed.clone(),
            tree: PrunedTree::new(&version.tree, keys),
        })
    }
}
