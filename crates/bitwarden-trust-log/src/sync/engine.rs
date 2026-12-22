use std::sync::Arc;

use bitwarden_crypto::{CoseSerializable, KeySlotIds, KeyStore};
use chrono::Utc;
use tokio::sync::Mutex;

use super::{
    Command, Draft, Event, Reader, Session, SessionError, StorageRepository, Submission, SyncError,
    SyncRemote, Synced, session::verify_served,
};
use crate::{ActorId, AppendError, Registry, TrustLog};

type Sign<'a> =
    dyn Fn(Option<TrustLog>, Draft) -> Result<Submission, AppendError> + Send + Sync + 'a;

/// Runs [`Session`]s against a server and local storage.
///
/// Operations on one engine run one after the other. Use one engine per storage: two engines can
/// overwrite each other's pins and pending links.
pub struct SyncEngine<R, S> {
    remote: R,
    storage: S,
    registry: Arc<Registry>,
    lock: Mutex<()>,
}

impl<R: SyncRemote, S: StorageRepository> SyncEngine<R, S> {
    /// Creates an engine for logs with the message types of `registry`.
    pub fn new(remote: R, storage: S, registry: Registry) -> Self {
        Self {
            remote,
            storage,
            registry: Arc::new(registry),
            lock: Mutex::new(()),
        }
    }

    /// Fetches, verifies and stores a log. Uploads the pending link, if there is one.
    pub async fn pull(&self, actor: ActorId, reader: Reader) -> Result<Synced, SyncError> {
        let _guard = self.lock.lock().await;

        let (session, command) = Session::pull(actor, reader, self.registry.clone());
        self.run(actor, session, command, None).await
    }

    /// Syncs the actor's own log, appends to it, and returns the result. The log is read the same
    /// way as in the last pull, or sparsely without application messages if there was none.
    ///
    /// After an error the link may still be stored, or already be on the log. Pull before appending
    /// the message again, and check [`Synced::outbox`]. If the app stopped before this returned, an
    /// empty outbox does not show that the message is missing from the log.
    pub async fn append<Ids: KeySlotIds>(
        &self,
        actor: ActorId,
        draft: Draft,
        key: Ids::Signing,
        store: &KeyStore<Ids>,
    ) -> Result<TrustLog, SyncError> {
        let _guard = self.lock.lock().await;

        let sign = |log, draft| sign(actor, log, draft, key, &self.registry, store);
        let (session, command) = Session::append(actor, draft, self.registry.clone())?;
        let synced = self.run(actor, session, command, Some(&sign)).await?;

        Ok(synced.log.ok_or(SessionError::LogMissing)?)
    }

    /// Returns the log as of the last sync, without contacting the server. `None` if the log was
    /// not synced before, or does not exist.
    pub async fn stored(&self, actor: ActorId) -> Result<Option<TrustLog>, SyncError> {
        let Some(stored) = self.storage.load(actor).await? else {
            return Ok(None);
        };

        let log = verify_served(
            actor,
            &stored.served,
            &stored.reader,
            &self.registry,
            stored.pin,
        )
        .map_err(SessionError::from)?;
        Ok(log)
    }

    async fn run(
        &self,
        actor: ActorId,
        mut session: Session,
        mut command: Command,
        sign: Option<&Sign<'_>>,
    ) -> Result<Synced, SyncError> {
        loop {
            let event = match command {
                Command::Load => Event::Loaded(self.storage.load(actor).await?),
                Command::Fetch(request) => Event::Fetched(self.remote.fetch(&request).await?),
                Command::Sign { log, draft } => {
                    let sign = sign.ok_or(SessionError::UnexpectedEvent)?;
                    Event::Signed(sign(log, draft)?)
                }
                Command::Save(log) => {
                    self.storage.save(actor, &log).await?;
                    Event::Saved
                }
                Command::Submit(submission) => self.submit(actor, &submission).await,
                Command::Done(synced) => return Ok(synced),
            };

            command = session.step(event)?;
        }
    }

    async fn submit(&self, actor: ActorId, submission: &Submission) -> Event {
        match self.remote.submit(actor, submission).await {
            Ok(outcome) => Event::Submitted(outcome),
            Err(error) => {
                tracing::warn!(%error, "Trust log link was not confirmed");
                Event::SubmitFailed
            }
        }
    }
}

fn sign<Ids: KeySlotIds>(
    actor: ActorId,
    log: Option<TrustLog>,
    draft: Draft,
    key: Ids::Signing,
    registry: &Registry,
    store: &KeyStore<Ids>,
) -> Result<Submission, AppendError> {
    let ctx = store.context();
    let now = Utc::now();

    match (log, draft) {
        (Some(mut log), Draft::Message { message, new_key }) => Ok(Submission {
            link: log.append(message, key, now, registry, &ctx)?,
            new_key: new_key.map(|key| key.to_cose()),
        }),
        (_, Draft::Genesis) => {
            let (_, link) = TrustLog::create(actor, key, now, &ctx)?;
            Ok(Submission {
                link,
                new_key: Some(ctx.get_verifying_key(key)?.to_cose()),
            })
        }
        (None, Draft::Message { .. }) => Err(AppendError::SignerNotValid),
    }
}
