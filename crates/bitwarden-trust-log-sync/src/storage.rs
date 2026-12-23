use std::sync::Arc;

use bitwarden_encoding::B64;
use bitwarden_state::{register_repository_item, repository::Repository};
use bitwarden_trust_log::{
    ActorId, Bitwarden, LinkHash, MessageType, Pin, Replay, Visibility,
    central::{EpochHash, LogId},
    sync::{CentralState, Reader, SeenEpoch, StorageError, StorageRepository, StoredLog},
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;
use thiserror::Error;

use crate::{
    remote::kind_name,
    wire::{LogModel, MalformedSignatureError, SubmissionModel},
};

const HASH_SIZE: usize = 32;

/// A stored trust log cannot be read.
#[derive(Debug, Error)]
enum MalformedRecordError {
    #[error(transparent)]
    Signature(#[from] MalformedSignatureError),
    #[error("The stored central log state is malformed")]
    Central,
    #[error("The stored visibility is unknown")]
    Visibility,
}

/// A stored trust log. The key is the kind and id of the actor, such as `user:<uuid>`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustLogRecord {
    pin: Option<PinModel>,
    log: LogModel,
    /// The message types of sparse replay. `None` for full replay.
    types: Option<Vec<u16>>,
    entitlement: u8,
    pending: Option<SubmissionModel>,
    central: Option<CentralModel>,
}

register_repository_item!(String => TrustLogRecord, "TrustLogRecord");

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PinModel {
    sequence: u64,
    hash: ByteArray<HASH_SIZE>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CentralModel {
    log_id: B64,
    epoch: Option<EpochModel>,
    /// How many links are proven.
    proven: u64,
    /// When each later link was first seen, in milliseconds since the Unix epoch.
    waiting: Vec<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EpochModel {
    number: u64,
    hash: B64,
}

impl From<&CentralState> for CentralModel {
    fn from(state: &CentralState) -> Self {
        Self {
            log_id: B64::from(state.log_id.as_bytes().as_slice()),
            epoch: state.epoch.map(|epoch| EpochModel {
                number: epoch.number,
                hash: B64::from(epoch.hash.as_bytes().as_slice()),
            }),
            proven: state.proven,
            waiting: state.waiting.clone(),
        }
    }
}

impl TryFrom<CentralModel> for CentralState {
    type Error = MalformedRecordError;

    fn try_from(model: CentralModel) -> Result<Self, Self::Error> {
        let log_id = model.log_id.as_bytes().try_into();

        Ok(Self {
            log_id: LogId::from_bytes(log_id.map_err(|_| MalformedRecordError::Central)?),
            epoch: model.epoch.map(TryInto::try_into).transpose()?,
            proven: model.proven,
            waiting: model.waiting,
        })
    }
}

impl TryFrom<EpochModel> for SeenEpoch {
    type Error = MalformedRecordError;

    fn try_from(model: EpochModel) -> Result<Self, Self::Error> {
        let hash = model.hash.as_bytes().try_into();

        Ok(Self {
            number: model.number,
            hash: EpochHash::from_bytes(hash.map_err(|_| MalformedRecordError::Central)?),
        })
    }
}

impl From<&StoredLog> for TrustLogRecord {
    fn from(log: &StoredLog) -> Self {
        let types = match &log.reader.replay {
            Replay::Full => None,
            Replay::Sparse { types } => Some(types.iter().map(|kind| kind.0).collect()),
        };

        Self {
            pin: log.pin.map(|pin| PinModel {
                sequence: pin.sequence,
                hash: ByteArray::new(*pin.hash.as_bytes()),
            }),
            log: LogModel::from(&log.served),
            types,
            entitlement: log.reader.entitlement.into(),
            pending: log.pending.as_ref().map(SubmissionModel::from),
            central: log.central.as_ref().map(CentralModel::from),
        }
    }
}

impl TrustLogRecord {
    fn into_log(self, actor: ActorId) -> Result<StoredLog, MalformedRecordError> {
        let replay = match self.types {
            None => Replay::Full,
            Some(types) => Replay::Sparse {
                types: types.into_iter().map(MessageType).collect(),
            },
        };
        let entitlement =
            Visibility::try_from(self.entitlement).map_err(|_| MalformedRecordError::Visibility)?;

        Ok(StoredLog {
            pin: self.pin.map(|pin| Pin {
                actor,
                sequence: pin.sequence,
                hash: LinkHash::from_bytes(pin.hash.into_array()),
            }),
            served: self.log.try_into()?,
            reader: Reader {
                replay,
                entitlement,
            },
            pending: self.pending.map(TryInto::try_into).transpose()?,
            central: self.central.map(TryInto::try_into).transpose()?,
        })
    }
}

/// Trust logs in an SDK repository.
pub struct SdkStorage {
    repository: Arc<dyn Repository<TrustLogRecord>>,
}

impl SdkStorage {
    /// Creates a storage on `repository`.
    pub fn new(repository: Arc<dyn Repository<TrustLogRecord>>) -> Self {
        Self { repository }
    }
}

#[async_trait::async_trait]
impl StorageRepository<Bitwarden> for SdkStorage {
    async fn load(&self, actor: ActorId) -> Result<Option<StoredLog>, StorageError> {
        let record = self
            .repository
            .get(record_key(actor))
            .await
            .map_err(StorageError::new)?;

        record
            .map(|record| record.into_log(actor))
            .transpose()
            .map_err(StorageError::new)
    }

    async fn save(&self, actor: ActorId, log: &StoredLog) -> Result<(), StorageError> {
        self.repository
            .set(record_key(actor), TrustLogRecord::from(log))
            .await
            .map_err(StorageError::new)
    }
}

fn record_key(actor: ActorId) -> String {
    format!("{}:{}", kind_name(actor.kind), actor.id)
}
