//! `epochs.json`: epochs, auditors and quorums.

use std::sync::Mutex;

use bitwarden_trust_log::protocol::central::{
    AuditError, AuditStorageError, Auditor, AuditorState, AuditorStorage, Epoch, EpochHash, LogId,
    Proposal, PrunedTree, Quorum, RootHash, SignedEpoch,
};
use serde::{Deserialize, Serialize};

use crate::{
    model::{
        Case, Entry, Hex, QuorumErrorName, parse, signature, signing_key, time, verifying_keys,
    },
    suite::TestSuite,
};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Vectors {
    pub description: String,
    pub log_id: Hex,
    pub cases: Cases,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cases {
    pub encodings: Vec<Case<EpochModel, EncodingOutput>>,
    pub malformed: Vec<Case<MalformedInput, MalformedOutput>>,
    pub audits: Vec<Case<AuditInput, AuditOutput>>,
    pub quorums: Vec<Case<QuorumInput, QuorumOutput>>,
    pub signatures: Vec<Case<SignaturesInput, SignaturesOutput>>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EpochModel {
    pub log_id: Hex,
    pub number: u64,
    pub previous_epoch_hash: Hex,
    pub root_hash: Hex,
    pub timestamp: u64,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EncodingOutput {
    pub epoch: Hex,
    pub hash: Hex,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MalformedInput {
    pub epoch: Hex,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MalformedOutput {
    pub error: MalformedName,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MalformedName {
    MalformedEpoch,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditInput {
    pub auditor: Hex,
    pub state: Option<StateModel>,
    pub proposals: Vec<ProposalModel>,
    pub time: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StateModel {
    pub number: u64,
    pub hash: Hex,
    pub root: Hex,
    pub timestamp: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposalModel {
    pub epoch: Hex,
    pub entries: Vec<Entry>,
    pub proof: Hex,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuditOutput {
    Signed(Signed),
    Refused(RefusalName),
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Signed {
    pub signature: Hex,
    pub state: StateModel,
}

/// The reasons that do not come from the storage or the key of the auditor.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RefusalName {
    WrongLog,
    Fork(u64),
    NotNext(u64),
    InvalidTime(u64),
    InvalidTree(u64),
    Outdated,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuorumInput {
    pub auditors: Vec<Hex>,
    pub dishonest: usize,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum QuorumOutput {
    Threshold(usize),
    Error(QuorumErrorName),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignaturesInput {
    pub auditors: Vec<Hex>,
    pub dishonest: usize,
    pub epoch: Hex,
    pub signatures: Vec<Hex>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignaturesOutput {
    pub is_met: bool,
}

impl EpochModel {
    pub fn decode(&self) -> Epoch {
        Epoch {
            log_id: LogId::from_bytes(self.log_id.array()),
            number: self.number,
            previous: EpochHash::from_bytes(self.previous_epoch_hash.array()),
            root: RootHash::from_bytes(self.root_hash.array()),
            timestamp: self.timestamp,
        }
    }
}

impl From<&Epoch> for StateModel {
    fn from(epoch: &Epoch) -> Self {
        Self {
            number: epoch.number,
            hash: Hex::new(epoch.hash::<TestSuite>().as_bytes()),
            root: Hex::new(epoch.root.as_bytes()),
            timestamp: epoch.timestamp,
        }
    }
}

impl From<&AuditorState> for StateModel {
    fn from(state: &AuditorState) -> Self {
        Self {
            number: state.number,
            hash: Hex::new(state.hash.as_bytes()),
            root: Hex::new(state.root.as_bytes()),
            timestamp: state.timestamp,
        }
    }
}

impl StateModel {
    fn decode(&self) -> AuditorState {
        AuditorState {
            number: self.number,
            hash: EpochHash::from_bytes(self.hash.array()),
            root: RootHash::from_bytes(self.root.array()),
            timestamp: self.timestamp,
        }
    }
}

impl From<&Proposal<TestSuite>> for ProposalModel {
    fn from(proposal: &Proposal<TestSuite>) -> Self {
        Self {
            epoch: Hex::new(proposal.epoch.to_bytes()),
            entries: proposal.entries.iter().map(Entry::from).collect(),
            proof: Hex::new(proposal.proof.to_bytes()),
        }
    }
}

impl ProposalModel {
    fn decode(&self) -> Proposal<TestSuite> {
        Proposal {
            epoch: Epoch::from_bytes(&self.epoch.0).unwrap(),
            entries: self.entries.iter().map(Entry::decode).collect(),
            proof: PrunedTree::from_bytes(&self.proof.0).unwrap(),
        }
    }
}

impl From<AuditError> for RefusalName {
    fn from(error: AuditError) -> Self {
        match error {
            AuditError::WrongLog => Self::WrongLog,
            AuditError::Fork(number) => Self::Fork(number),
            AuditError::NotNext(number) => Self::NotNext(number),
            AuditError::InvalidTime(number) => Self::InvalidTime(number),
            AuditError::InvalidTree(number) => Self::InvalidTree(number),
            AuditError::Outdated => Self::Outdated,
            AuditError::Storage(_) | AuditError::Sign(_) => panic!("{error}"),
        }
    }
}

struct MemoryStorage(Mutex<Option<AuditorState>>);

#[async_trait::async_trait]
impl AuditorStorage for MemoryStorage {
    async fn load(&self) -> Result<Option<AuditorState>, AuditStorageError> {
        Ok(*self.0.lock().unwrap())
    }

    async fn replace(
        &self,
        previous: Option<&AuditorState>,
        state: &AuditorState,
    ) -> Result<(), AuditStorageError> {
        let mut stored = self.0.lock().unwrap();
        if stored.as_ref() != previous {
            return Err(AuditStorageError::new("The state was changed"));
        }

        *stored = Some(*state);
        Ok(())
    }
}

pub fn vectors() -> Vectors {
    parse(include_str!(
        "../../../../test-vectors/trust-log/epochs.json"
    ))
}

#[test]
fn encodings() {
    for case in vectors().cases.encodings {
        let epoch = case.input.decode();
        let output = EncodingOutput {
            epoch: Hex::new(epoch.to_bytes()),
            hash: Hex::new(epoch.hash::<TestSuite>().as_bytes()),
        };
        assert_eq!(output, case.expected, "{}", case.name);

        let decoded = Epoch::from_bytes(&case.expected.epoch.0);
        assert_eq!(decoded, Some(epoch), "{}", case.name);
    }
}

#[test]
fn malformed() {
    for case in vectors().cases.malformed {
        let error = Epoch::from_bytes(&case.input.epoch.0).ok_or(MalformedName::MalformedEpoch);
        assert_eq!(error.as_ref(), Err(&case.expected.error), "{}", case.name);
    }
}

#[tokio::test]
async fn audits() {
    let vectors = vectors();
    let log_id = LogId::from_bytes(vectors.log_id.array());

    for case in vectors.cases.audits {
        let input = &case.input;
        let state = input.state.as_ref().map(StateModel::decode);
        let proposals: Vec<_> = input.proposals.iter().map(ProposalModel::decode).collect();
        let auditor = Auditor::<TestSuite, _>::new(log_id, MemoryStorage(Mutex::new(state)));

        let result = auditor
            .audit(&proposals, time(input.time), &signing_key(&input.auditor))
            .await;
        let stored = auditor.state().await.unwrap();
        let output = match result {
            Ok(signature) => AuditOutput::Signed(Signed {
                signature: Hex::new(signature.0),
                state: StateModel::from(&stored.unwrap()),
            }),
            Err(error) => {
                assert_eq!(stored, state, "{}", case.name);
                AuditOutput::Refused(error.into())
            }
        };
        assert_eq!(output, case.expected, "{}", case.name);
    }
}

#[test]
fn quorums() {
    for case in vectors().cases.quorums {
        let auditors = verifying_keys(&case.input.auditors);
        let output = match Quorum::<TestSuite>::new(auditors, case.input.dishonest) {
            Ok(quorum) => QuorumOutput::Threshold(quorum.threshold()),
            Err(error) => QuorumOutput::Error(error.into()),
        };
        assert_eq!(output, case.expected, "{}", case.name);
    }
}

#[test]
fn signatures() {
    for case in vectors().cases.signatures {
        let input = &case.input;
        let quorum =
            Quorum::<TestSuite>::new(verifying_keys(&input.auditors), input.dishonest).unwrap();
        let signed = SignedEpoch {
            epoch: Epoch::from_bytes(&input.epoch.0).unwrap(),
            signatures: input.signatures.iter().map(signature).collect(),
        };
        let is_met = quorum.is_met(&signed);
        assert_eq!(is_met, case.expected.is_met, "{}", case.name);
    }
}
