//! `client.json`: comparing a trust log with the central log.

use std::sync::Arc;

use bitwarden_trust_log::protocol::{
    central::{Epoch, EpochHash, EpochProof, LogId, PrunedTree, Quorum, SignedEpoch},
    log::{Anchor, Replay, Visibility},
    sync::{
        Assurance, CentralPolicy, CentralState, Command, Event, Fetched, Reader, SeenEpoch,
        ServedLog, Session, SessionError, StoredLog,
    },
};
use chrono::TimeDelta;
use serde::{Deserialize, Serialize};

use crate::{
    model::{
        Actor, Case, ContradictionName, Hex, Link, RegisteredType, UnprovenName, parse, registry,
        signature, time, verifying_keys,
    },
    suite::TestSuite,
};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Vectors {
    pub description: String,
    pub actor: Actor,
    pub registry: Vec<RegisteredType>,
    pub keys: Vec<Hex>,
    pub policy: Policy,
    pub cases: Cases,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub log_id: Hex,
    pub auditors: Vec<Hex>,
    pub dishonest: usize,
    pub max_age: i64,
    pub max_delay: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cases {
    pub pulls: Vec<Case<PullInput, PullOutput>>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PullInput {
    pub time: i64,
    pub state: Option<StateModel>,
    pub links: Vec<Link>,
    pub proof: Option<ProofModel>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofModel {
    pub epoch: Hex,
    pub signatures: Vec<Hex>,
    pub tree: Hex,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StateModel {
    pub log_id: Hex,
    pub epoch: Option<SeenModel>,
    pub proven: u64,
    pub waiting: Vec<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeenModel {
    pub number: u64,
    pub hash: Hex,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PullOutput {
    pub result: PullResult,
    pub state: StateModel,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum PullResult {
    Proven { links: u64, time: i64 },
    Unproven(UnprovenName),
    Refused(ContradictionName),
}

impl From<&EpochProof<TestSuite>> for ProofModel {
    fn from(proof: &EpochProof<TestSuite>) -> Self {
        Self {
            epoch: Hex::new(proof.epoch.epoch.to_bytes()),
            signatures: proof
                .epoch
                .signatures
                .iter()
                .map(|signature| Hex::new(signature.0))
                .collect(),
            tree: Hex::new(proof.tree.to_bytes()),
        }
    }
}

impl ProofModel {
    fn decode(&self) -> EpochProof<TestSuite> {
        EpochProof {
            epoch: SignedEpoch {
                epoch: Epoch::from_bytes(&self.epoch.0).unwrap(),
                signatures: self.signatures.iter().map(signature).collect(),
            },
            tree: PrunedTree::from_bytes(&self.tree.0).unwrap(),
        }
    }
}

impl From<&CentralState> for StateModel {
    fn from(state: &CentralState) -> Self {
        Self {
            log_id: Hex::new(state.log_id.as_bytes()),
            epoch: state.epoch.map(|epoch| SeenModel {
                number: epoch.number,
                hash: Hex::new(epoch.hash.as_bytes()),
            }),
            proven: state.proven,
            waiting: state.waiting.clone(),
        }
    }
}

impl StateModel {
    fn decode(&self) -> CentralState {
        CentralState {
            log_id: LogId::from_bytes(self.log_id.array()),
            epoch: self.epoch.as_ref().map(|epoch| SeenEpoch {
                number: epoch.number,
                hash: EpochHash::from_bytes(epoch.hash.array()),
            }),
            proven: self.proven,
            waiting: self.waiting.clone(),
        }
    }
}

impl Policy {
    pub fn decode(&self) -> CentralPolicy<TestSuite> {
        CentralPolicy {
            log_id: LogId::from_bytes(self.log_id.array()),
            quorum: Quorum::new(verifying_keys(&self.auditors), self.dishonest).unwrap(),
            max_age: TimeDelta::milliseconds(self.max_age),
            max_delay: TimeDelta::milliseconds(self.max_delay),
        }
    }
}

pub fn vectors() -> Vectors {
    parse(include_str!(
        "../../../../test-vectors/trust-log/client.json"
    ))
}

/// Pulls a log. Only the central state is stored from before.
fn pull(vectors: &Vectors, input: &PullInput) -> PullOutput {
    let reader = Reader {
        replay: Replay::Full,
        entitlement: Visibility::Private,
    };
    let stored = input.state.as_ref().map(|state| StoredLog {
        pin: None,
        served: ServedLog::default(),
        reader: reader.clone(),
        pending: None,
        central: Some(state.decode()),
    });
    let fetched = Fetched {
        log: ServedLog {
            links: input.links.iter().map(Link::decode).collect(),
            keys: vectors.keys.iter().map(|key| key.0.clone()).collect(),
        },
        proof: input.proof.as_ref().map(ProofModel::decode),
    };

    let registry = Arc::new(registry(&vectors.registry));
    let (session, _) =
        Session::<TestSuite>::pull(vectors.actor.id(), reader, Anchor::FirstContact, registry);
    let mut session = session.with_central_log(vectors.policy.decode());

    session.step(Event::Loaded(stored)).unwrap();
    let command = session.step(Event::Fetched {
        fetched,
        now: time(input.time),
    });
    let Ok(Command::Save(saved)) = command else {
        panic!("{command:?}");
    };

    let result = match session.step(Event::Saved) {
        Ok(Command::Done(synced)) => match synced.assurance {
            Assurance::Proven { links, time } => PullResult::Proven {
                links,
                time: time.timestamp_millis(),
            },
            Assurance::Unproven(reason) => PullResult::Unproven(reason.into()),
            Assurance::NotChecked => panic!("The log was not compared"),
        },
        Err(SessionError::CentralLog(error)) => PullResult::Refused(error.into()),
        other => panic!("{other:?}"),
    };
    PullOutput {
        result,
        state: StateModel::from(&saved.central.unwrap()),
    }
}

#[test]
fn pulls() {
    let vectors = vectors();

    for case in &vectors.cases.pulls {
        let output = pull(&vectors, &case.input);
        assert_eq!(output, case.expected, "{}", case.name);
    }
}
