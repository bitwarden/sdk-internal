//! The JSON form of a log, shared by the API and local storage.

use bitwarden_central_log::{Epoch, EpochProof, PrunedTree, SignedEpoch};
use bitwarden_crypto::{CoseKeyBytes, CoseSerializable, CoseSign1Bytes, SignedObject};
use bitwarden_encoding::B64;
use bitwarden_trust_log::{
    EncodedLink,
    sync::{Fetched, ServedLog, Submission},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// A signature is not a valid COSE_Sign1 structure.
#[derive(Debug, Error)]
#[error("A trust log signature is malformed")]
pub(crate) struct MalformedSignatureError;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LinkModel {
    outer: B64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<B64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inner: Option<B64>,
}

impl From<&EncodedLink> for LinkModel {
    fn from(link: &EncodedLink) -> Self {
        Self {
            outer: B64::from(link.outer.as_slice()),
            signature: link
                .signature
                .as_ref()
                .map(|signature| B64::from(signature.to_cose().as_ref())),
            inner: link.inner.as_deref().map(B64::from),
        }
    }
}

impl TryFrom<LinkModel> for EncodedLink {
    type Error = MalformedSignatureError;

    fn try_from(model: LinkModel) -> Result<Self, Self::Error> {
        let signature = model.signature.map(decode_signature).transpose()?;

        Ok(Self {
            outer: model.outer.into_bytes(),
            signature,
            inner: model.inner.map(B64::into_bytes),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LogModel {
    links: Vec<LinkModel>,
    verifying_keys: Vec<B64>,
}

impl From<&ServedLog> for LogModel {
    fn from(log: &ServedLog) -> Self {
        Self {
            links: log.links.iter().map(LinkModel::from).collect(),
            verifying_keys: log.keys.iter().map(encode_key).collect(),
        }
    }
}

impl TryFrom<LogModel> for ServedLog {
    type Error = MalformedSignatureError;

    fn try_from(model: LogModel) -> Result<Self, Self::Error> {
        let links: Result<Vec<_>, _> = model.links.into_iter().map(EncodedLink::try_from).collect();

        Ok(Self {
            links: links?,
            keys: model
                .verifying_keys
                .iter()
                .map(CoseKeyBytes::from)
                .collect(),
        })
    }
}

/// A log with its proof, as served.
#[derive(Debug, Deserialize)]
pub(crate) struct FetchedModel {
    #[serde(flatten)]
    log: LogModel,
    #[serde(default)]
    proof: Option<Value>,
}

impl TryFrom<FetchedModel> for Fetched {
    type Error = MalformedSignatureError;

    fn try_from(model: FetchedModel) -> Result<Self, Self::Error> {
        Ok(Self {
            log: model.log.try_into()?,
            // A proof in an unknown format counts as missing.
            proof: model.proof.and_then(decode_proof),
        })
    }
}

#[derive(Debug, Deserialize)]
struct ProofModel {
    epoch: B64,
    signatures: Vec<B64>,
    tree: B64,
}

fn decode_proof(proof: Value) -> Option<EpochProof> {
    let model: ProofModel = serde_json::from_value(proof).ok()?;
    let signatures = model.signatures.into_iter().map(decode_signature);

    Some(EpochProof {
        epoch: SignedEpoch {
            epoch: Epoch::from_bytes(model.epoch.as_bytes())?,
            signatures: signatures.collect::<Result<_, _>>().ok()?,
        },
        tree: PrunedTree::from_bytes(model.tree.as_bytes()).ok()?,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SubmissionModel {
    #[serde(flatten)]
    link: LinkModel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verifying_key: Option<B64>,
}

impl From<&Submission> for SubmissionModel {
    fn from(submission: &Submission) -> Self {
        Self {
            link: LinkModel::from(&submission.link),
            verifying_key: submission.new_key.as_ref().map(encode_key),
        }
    }
}

impl TryFrom<SubmissionModel> for Submission {
    type Error = MalformedSignatureError;

    fn try_from(model: SubmissionModel) -> Result<Self, Self::Error> {
        Ok(Self {
            link: model.link.try_into()?,
            new_key: model.verifying_key.as_ref().map(CoseKeyBytes::from),
        })
    }
}

fn decode_signature(bytes: B64) -> Result<SignedObject, MalformedSignatureError> {
    SignedObject::from_cose(&CoseSign1Bytes::from(bytes.into_bytes()))
        .map_err(|_| MalformedSignatureError)
}

fn encode_key(key: &CoseKeyBytes) -> B64 {
    B64::from(key.as_ref())
}
