use super::{
    FetchRequest, RemoteError, ServedLog, StorageError, StoredLog, Submission, SubmitOutcome,
};
use crate::ActorId;

/// The untrusted server that stores and serves trust logs.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait SyncRemote: Send + Sync {
    /// Returns every link of a log and the public keys of its actor.
    async fn fetch(&self, request: &FetchRequest) -> Result<ServedLog, RemoteError>;

    /// Uploads a link. Returns an error if it is unknown whether the server stored it.
    async fn submit(
        &self,
        actor: ActorId,
        submission: &Submission,
    ) -> Result<SubmitOutcome, RemoteError>;
}

/// Trusted local storage.
#[async_trait::async_trait]
pub trait StorageRepository: Send + Sync {
    /// Returns what was last saved for the actor. Returns an error, not `None`, if it cannot be
    /// read.
    async fn load(&self, actor: ActorId) -> Result<Option<StoredLog>, StorageError>;

    /// Replaces what is stored for the actor. Returns an error only if nothing was changed.
    async fn save(&self, actor: ActorId, log: &StoredLog) -> Result<(), StorageError>;
}
