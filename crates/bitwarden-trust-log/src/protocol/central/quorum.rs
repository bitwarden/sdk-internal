use std::{collections::BTreeSet, sync::Arc};

use thiserror::Error;

use super::{Epoch, SignedEpoch};
use crate::protocol::{KeyIdentity, Purpose, Suite};

/// How many signatures of an epoch are looked at.
const MAX_SIGNATURES: usize = 64;

/// The auditors cannot form a quorum.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum QuorumError {
    /// Dishonest auditors could sign two versions of an epoch, however many signatures are needed.
    #[error("There are too few auditors")]
    TooFewAuditors,
    /// Epochs are limited to 64 signatures.
    #[error("There are too many auditors")]
    TooManyAuditors,
    /// An auditor is listed twice.
    #[error("An auditor is listed twice")]
    DuplicateAuditor,
    /// The key of an auditor cannot sign epochs.
    #[error("The key of an auditor is not supported")]
    UnsupportedKey,
}

/// The auditors a party trusts, and how many of them must sign an epoch.
///
/// Any two quorums share an honest auditor. An honest auditor signs one epoch per number, so two
/// versions of an epoch cannot both be signed:
///
/// ```text
///  4 auditors, 1 dishonest, 3 signatures needed
///
///  version A:  1  2  3
///  version B:     2  3  4     shares 2 and 3, one of which is honest
/// ```
#[derive(Debug)]
pub struct Quorum<S: Suite> {
    auditors: Arc<[S::VerifyingKey]>,
    threshold: usize,
}

// A derive would require that the keys can be cloned.
impl<S: Suite> Clone for Quorum<S> {
    fn clone(&self) -> Self {
        Self {
            auditors: self.auditors.clone(),
            threshold: self.threshold,
        }
    }
}

impl<S: Suite> Quorum<S> {
    /// Creates a quorum that stays safe while at most `dishonest` auditors sign anything they are
    /// asked to.
    pub fn new(auditors: Vec<S::VerifyingKey>, dishonest: usize) -> Result<Self, QuorumError> {
        if dishonest >= auditors.len() {
            return Err(QuorumError::TooFewAuditors);
        }
        if auditors.len() > MAX_SIGNATURES {
            return Err(QuorumError::TooManyAuditors);
        }
        let identities: Option<Vec<KeyIdentity>> = auditors.iter().map(S::identify).collect();
        let identities = identities.ok_or(QuorumError::UnsupportedKey)?;

        let mut thumbprints = BTreeSet::new();
        for identity in &identities {
            if !thumbprints.insert(identity.thumbprint) {
                return Err(QuorumError::DuplicateAuditor);
            }
        }

        // Two sets of t out of n auditors share at least 2t - n. That must be more than f.
        let threshold = (auditors.len() + dishonest) / 2 + 1;
        Ok(Self {
            auditors: auditors.into(),
            threshold,
        })
    }

    /// Returns how many auditors must sign an epoch.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Returns whether enough auditors signed the epoch. Ignores signatures of others, and all
    /// after the first 64.
    ///
    /// The caller also has to check [`Epoch::log_id`] and [`Epoch::timestamp`].
    pub fn is_met(&self, signed: &SignedEpoch<S>) -> bool {
        self.signers(signed).len() >= self.threshold
    }

    /// Returns the positions of the auditors with a valid signature.
    pub(crate) fn signers(&self, signed: &SignedEpoch<S>) -> BTreeSet<usize> {
        let mut signers = BTreeSet::new();
        for signature in signed.signatures.iter().take(MAX_SIGNATURES) {
            signers.extend(self.signer(&signed.epoch, signature, &signers));
        }
        signers
    }

    /// Returns the position of the auditor who made the signature, unless it is in `except`.
    pub(crate) fn signer(
        &self,
        epoch: &Epoch,
        signature: &S::Signature,
        except: &BTreeSet<usize>,
    ) -> Option<usize> {
        let hash = epoch.hash::<S>();

        self.auditors
            .iter()
            .enumerate()
            .filter(|(position, _)| !except.contains(position))
            .find(|(_, auditor)| {
                S::verify(
                    auditor,
                    signature,
                    Purpose::CentralLogEpoch,
                    hash.as_bytes(),
                )
                .is_ok()
            })
            .map(|(position, _)| position)
    }
}
