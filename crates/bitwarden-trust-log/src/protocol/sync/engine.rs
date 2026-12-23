use std::sync::Arc;

use bitwarden_crypto::{CoseSerializable, KeySlotIds, KeyStore};
use chrono::{DateTime, Utc};
use tokio::sync::Mutex;

use super::{
    Appended, CentralPolicy, Command, Draft, Event, Reader, Session, SessionError,
    StorageRepository, Submission, SyncError, SyncRemote, Synced, session::verify_served,
};
use crate::protocol::log::{ActorId, AppendError, Registry, TrustLog};

type Clock = Box<dyn Fn() -> DateTime<Utc> + Send + Sync>;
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
    policy: Option<CentralPolicy>,
    clock: Clock,
    lock: Mutex<()>,
}

impl<R: SyncRemote, S: StorageRepository> SyncEngine<R, S> {
    /// Creates an engine for logs with the message types of `registry`.
    pub fn new(remote: R, storage: S, registry: Registry) -> Self {
        Self {
            remote,
            storage,
            registry: Arc::new(registry),
            policy: None,
            clock: Box::new(Utc::now),
            lock: Mutex::new(()),
        }
    }

    /// Compares every log with a central log.
    pub fn with_central_log(self, policy: CentralPolicy) -> Self {
        Self {
            policy: Some(policy),
            ..self
        }
    }

    /// Replaces the system clock.
    pub fn with_clock(self, clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static) -> Self {
        Self {
            clock: Box::new(clock),
            ..self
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
    ) -> Result<Appended, SyncError> {
        let _guard = self.lock.lock().await;

        let sign = |log, draft| {
            let now = (self.clock)();
            sign(actor, log, draft, key, now, &self.registry, store)
        };
        let (session, command) = Session::append(actor, draft, self.registry.clone())?;
        let synced = self.run(actor, session, command, Some(&sign)).await?;

        Ok(Appended {
            log: synced.log.ok_or(SessionError::LogMissing)?,
            assurance: synced.assurance,
        })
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
        if let Some(policy) = &self.policy {
            session = session.with_central_log(policy.clone());
        }

        loop {
            let event = match command {
                Command::Load => Event::Loaded(self.storage.load(actor).await?),
                Command::Fetch(request) => Event::Fetched {
                    fetched: self.remote.fetch(&request).await?,
                    now: (self.clock)(),
                },
                Command::Sign { log, draft } => {
                    let sign = sign.ok_or(SessionError::UnexpectedEvent)?;
                    Event::Signed(sign(log, draft)?)
                }
                Command::Save(log) => {
                    if let Err(error) = self.storage.save(actor, &log).await {
                        // A lie of the server matters more than a failed save.
                        let refusal = session.refusal().map(SessionError::from);
                        return Err(refusal.map_or(error.into(), SyncError::from));
                    }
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
    now: DateTime<Utc>,
    registry: &Registry,
    store: &KeyStore<Ids>,
) -> Result<Submission, AppendError> {
    let ctx = store.context();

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
