use std::sync::Arc;

use bitwarden_state::{register_repository_item, repository::Repository};
use bitwarden_trust_log::{
    ActorId, LinkHash, MessageType, Pin, Replay, Visibility,
    sync::{Reader, StorageError, StorageRepository, StoredLog},
};
use serde::{Deserialize, Serialize};

use crate::{
    remote::kind_name,
    wire::{LogModel, MalformedSignatureError, SubmissionModel},
};

/// A stored trust log. The key is the kind and id of the actor, such as `user:<uuid>`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustLogRecord {
    pin: Option<PinModel>,
    log: LogModel,
    /// The message types of sparse replay. `None` for full replay.
    types: Option<Vec<u16>>,
    entitlement: Visibility,
    pending: Option<SubmissionModel>,
}

register_repository_item!(String => TrustLogRecord, "TrustLogRecord");

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PinModel {
    sequence: u64,
    hash: LinkHash,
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
                hash: pin.hash,
            }),
            log: LogModel::from(&log.served),
            types,
            entitlement: log.reader.entitlement,
            pending: log.pending.as_ref().map(SubmissionModel::from),
        }
    }
}

impl TrustLogRecord {
    fn into_log(self, actor: ActorId) -> Result<StoredLog, MalformedSignatureError> {
        let replay = match self.types {
            None => Replay::Full,
            Some(types) => Replay::Sparse {
                types: types.into_iter().map(MessageType).collect(),
            },
        };

        Ok(StoredLog {
            pin: self.pin.map(|pin| Pin {
                actor,
                sequence: pin.sequence,
                hash: pin.hash,
            }),
            served: self.log.try_into()?,
            reader: Reader {
                replay,
                entitlement: self.entitlement,
            },
            pending: self.pending.map(TryInto::try_into).transpose()?,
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
impl StorageRepository for SdkStorage {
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
