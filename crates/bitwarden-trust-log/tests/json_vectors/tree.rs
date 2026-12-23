//! `tree.json`: the tree of the central log.

use bitwarden_trust_log::protocol::{
    Purpose,
    central::{CentralLog, EntryKey, LogId, Lookup, MalformedProofError, PrunedTree, Quorum},
    log::LinkHash,
    sync,
};
use chrono::DateTime;
use serde::{Deserialize, Serialize};

use crate::{
    model::{Actor, Case, Entry, Hex, entry_key, parse},
    suite::{TestKey, TestSuite},
};

const AUDITOR: u32 = 10;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Vectors {
    pub description: String,
    pub cases: Cases,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cases {
    pub entries: Vec<Case<EntryInput, Entry>>,
    pub roots: Vec<Case<RootInput, RootOutput>>,
    pub proofs: Vec<Case<ProofInput, ProofOutput>>,
    pub malformed: Vec<Case<MalformedInput, MalformedOutput>>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntryInput {
    pub actor: Actor,
    pub sequence: u64,
    pub link_hash: Hex,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RootInput {
    pub entries: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RootOutput {
    pub root: Hex,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofInput {
    pub entries: Vec<Entry>,
    pub covered: Vec<Hex>,
    pub lookups: Vec<Hex>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofOutput {
    pub proof: Hex,
    pub root: Hex,
    pub answers: Vec<Answer>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Answer {
    Present(Hex),
    Absent,
    NotCovered,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MalformedInput {
    pub proof: Hex,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MalformedOutput {
    pub error: MalformedName,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MalformedName {
    MalformedProof,
}

impl From<MalformedProofError> for MalformedName {
    fn from(_: MalformedProofError) -> Self {
        Self::MalformedProof
    }
}

impl From<Lookup> for Answer {
    fn from(lookup: Lookup) -> Self {
        match lookup {
            Lookup::Present(value) => Self::Present(Hex::new(value.as_bytes())),
            Lookup::Absent => Self::Absent,
            Lookup::NotCovered => Self::NotCovered,
        }
    }
}

pub fn vectors() -> Vectors {
    parse(include_str!("../../../../test-vectors/trust-log/tree.json"))
}

/// Publishes one epoch per entry, so that the entries are added to the tree in the given order.
pub fn build(entries: &[Entry]) -> CentralLog<TestSuite> {
    let auditor = TestKey::new(AUDITOR);
    let quorum = Quorum::new(vec![auditor.to_verifying_key()], 0).unwrap();
    let mut log = CentralLog::new(LogId::from_bytes([0; 16]), quorum);

    publish(&mut log, &auditor);
    for entry in entries {
        let (key, value) = entry.decode();
        log.insert(key, value).unwrap();
        publish(&mut log, &auditor);
    }
    log
}

fn publish(log: &mut CentralLog<TestSuite>, auditor: &TestKey) {
    let hash = log.propose(DateTime::UNIX_EPOCH).epoch.hash::<TestSuite>();
    log.add_signature(auditor.sign(Purpose::CentralLogEpoch, hash.as_bytes()))
        .unwrap();
}

pub fn root(entries: &[Entry]) -> Hex {
    Hex::new(build(entries).published().unwrap().epoch.root.as_bytes())
}

/// Leaves out what is not needed to look up the covered keys, then looks up all keys.
pub fn prove(input: &ProofInput) -> ProofOutput {
    let covered: Vec<EntryKey> = input.covered.iter().map(entry_key).collect();
    let proof = build(&input.entries).prove(&covered).unwrap();
    let proof = proof.tree.to_bytes();

    let decoded = PrunedTree::<TestSuite>::from_bytes(&proof).unwrap();
    ProofOutput {
        proof: Hex::new(&proof),
        root: Hex::new(decoded.root().as_bytes()),
        answers: input
            .lookups
            .iter()
            .map(|key| decoded.get(&entry_key(key)).into())
            .collect(),
    }
}

#[test]
fn entries() {
    for case in vectors().cases.entries {
        let input = &case.input;
        let key = sync::entry_key::<TestSuite>(input.actor.id(), input.sequence);
        let value = sync::entry_value(LinkHash::from_bytes(input.link_hash.array()));
        assert_eq!(Entry::from(&(key, value)), case.expected, "{}", case.name);
    }
}

#[test]
fn roots() {
    for case in vectors().cases.roots {
        let root = root(&case.input.entries);
        assert_eq!(root, case.expected.root, "{}", case.name);
    }
}

#[test]
fn proofs() {
    for case in vectors().cases.proofs {
        assert_eq!(prove(&case.input), case.expected, "{}", case.name);
        assert_eq!(
            root(&case.input.entries),
            case.expected.root,
            "{}",
            case.name
        );
    }
}

#[test]
fn malformed() {
    for case in vectors().cases.malformed {
        let error = PrunedTree::<TestSuite>::from_bytes(&case.input.proof.0)
            .map(|tree| tree.root())
            .map_err(MalformedName::from);
        assert_eq!(error.as_ref(), Err(&case.expected.error), "{}", case.name);
    }
}
