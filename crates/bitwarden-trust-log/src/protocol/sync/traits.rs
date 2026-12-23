use super::{
    FetchRequest, Fetched, RemoteError, StorageError, StoredLog, Submission, SubmitOutcome,
};
use crate::protocol::{Suite, log::ActorId};

/// The untrusted server that stores and serves trust logs.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait SyncRemote<S: Suite>: Send + Sync {
    /// Returns every link of a log, the public keys of its actor, and the requested proof.
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched<S>, RemoteError>;

    /// Uploads a link. Returns an error if it is unknown whether the server stored it.
    async fn submit(
        &self,
        actor: ActorId,
        submission: &Submission<S>,
    ) -> Result<SubmitOutcome, RemoteError>;
}

/// Trusted local storage.
#[async_trait::async_trait]
pub trait StorageRepository<S: Suite>: Send + Sync {
    /// Returns what was last saved for the actor. Returns an error, not `None`, if it cannot be
    /// read.
    async fn load(&self, actor: ActorId) -> Result<Option<StoredLog<S>>, StorageError>;

    /// Replaces what is stored for the actor. Returns an error only if nothing was changed.
    async fn save(&self, actor: ActorId, log: &StoredLog<S>) -> Result<(), StorageError>;
}
