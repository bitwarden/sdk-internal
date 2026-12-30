//! The protocol with the [`TestSuite`], shared by the simulations.

#![allow(dead_code)]

use bitwarden_trust_log::protocol::{central, log, sync};

use self::suite::TestSuite;

pub mod suite;

/// The size of an ML-DSA-44 signature. Size reports use it in place of the size of a
/// [`suite::TestSignature`].
/// Ref: <https://doi.org/10.6028/NIST.FIPS.204>, table 2
pub const ML_DSA_44_SIGNATURE_SIZE: usize = 2_420;

pub type EncodedLink = log::EncodedLink<TestSuite>;
pub type TrustLog = log::TrustLog<TestSuite>;
pub type Verifier<'a> = log::Verifier<'a, TestSuite>;

pub type Auditor<St> = central::Auditor<TestSuite, St>;
pub type CentralLog = central::CentralLog<TestSuite>;
pub type EpochProof = central::EpochProof<TestSuite>;
pub type Proposal = central::Proposal<TestSuite>;
pub type PrunedTree = central::PrunedTree<TestSuite>;
pub type Quorum = central::Quorum<TestSuite>;
pub type SignedEpoch = central::SignedEpoch<TestSuite>;

pub type Appended = sync::Appended<TestSuite>;
pub type CentralPolicy = sync::CentralPolicy<TestSuite>;
pub type Command = sync::Command<TestSuite>;
pub type Draft = sync::Draft<TestSuite>;
pub type Event = sync::Event<TestSuite>;
pub type Fetched = sync::Fetched<TestSuite>;
pub type ServedLog = sync::ServedLog<TestSuite>;
pub type Session = sync::Session<TestSuite>;
pub type StoredLog = sync::StoredLog<TestSuite>;
pub type Submission = sync::Submission<TestSuite>;
pub type SyncEngine<R, St> = sync::SyncEngine<TestSuite, R, St>;
pub type Synced = sync::Synced<TestSuite>;
