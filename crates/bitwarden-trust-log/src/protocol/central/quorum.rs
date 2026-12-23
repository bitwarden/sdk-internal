use std::{collections::BTreeSet, sync::Arc};

use bitwarden_crypto::{
    CoseKeyThumbprintExt, CryptoError, SignatureAlgorithm, SignedObject, SigningNamespace,
    VerifyingKey,
};
use serde_bytes::ByteArray;
use thiserror::Error;

use super::{Epoch, SignedEpoch};
use crate::protocol::bytes::HASH_SIZE;

/// How many signatures of an epoch are looked at.
const MAX_SIGNATURES: usize = 64;

/// The auditors cannot form a quorum.
#[derive(Debug, Error)]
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
    /// Auditors sign with ML-DSA-44.
    #[error("The key of an auditor is not supported")]
    UnsupportedKey,
    /// A key could not be read.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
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
#[derive(Clone, Debug)]
pub struct Quorum {
    auditors: Arc<[VerifyingKey]>,
    threshold: usize,
}

impl Quorum {
    /// Creates a quorum that stays safe while at most `dishonest` auditors sign anything they are
    /// asked to.
    pub fn new(auditors: Vec<VerifyingKey>, dishonest: usize) -> Result<Self, QuorumError> {
        if dishonest >= auditors.len() {
            return Err(QuorumError::TooFewAuditors);
        }
        if auditors.len() > MAX_SIGNATURES {
            return Err(QuorumError::TooManyAuditors);
        }
        let is_supported = |key: &VerifyingKey| key.algorithm() == SignatureAlgorithm::MlDsa44;
        if !auditors.iter().all(is_supported) {
            return Err(QuorumError::UnsupportedKey);
        }

        let mut thumbprints = BTreeSet::new();
        for auditor in &auditors {
            if !thumbprints.insert(*auditor.thumbprint()?.as_bytes()) {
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
    pub fn is_met(&self, signed: &SignedEpoch) -> bool {
        self.signers(signed).len() >= self.threshold
    }

    /// Returns the positions of the auditors with a valid signature.
    pub(crate) fn signers(&self, signed: &SignedEpoch) -> BTreeSet<usize> {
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
        signature: &SignedObject,
        except: &BTreeSet<usize>,
    ) -> Option<usize> {
        let hash = epoch.hash();

        self.auditors
            .iter()
            .enumerate()
            .filter(|(position, _)| !except.contains(position))
            .find(|(_, auditor)| {
                let signed: Result<ByteArray<HASH_SIZE>, _> =
                    signature.verify_and_unwrap(auditor, &SigningNamespace::CentralLogEpoch);
                signed.is_ok_and(|signed| signed.into_array() == *hash.as_bytes())
            })
            .map(|(position, _)| position)
    }
}
