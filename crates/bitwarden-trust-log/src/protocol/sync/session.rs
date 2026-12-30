use std::{collections::BTreeSet, mem, sync::Arc};

use chrono::{DateTime, Utc};

use super::{
    Assurance, CentralLogError, CentralPolicy, CentralState, Draft, FetchRequest, Fetched, Outbox,
    Reader, ServedLog, SessionError, StoredLog, Submission, SubmitOutcome, Synced,
};
use crate::protocol::{
    Suite, Thumbprint,
    central::EpochProof,
    log::{
        ActorId, Anchor, EncodedLink, Message, Pin, Registry, Replay, TrustLog, Verifier,
        VerifyError, VerifyErrorReason, Visibility,
    },
};

/// What the driver of a [`Session`] does next.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Command<S: Suite> {
    /// Load the stored log. Answer with [`Event::Loaded`].
    Load,
    /// Fetch the log. Answer with [`Event::Fetched`].
    Fetch(FetchRequest),
    /// Sign the draft as the next link of the log. Answer with [`Event::Signed`].
    Sign {
        /// The log to append to. `None` for a genesis link.
        log: Option<TrustLog<S>>,
        /// What to sign.
        draft: Draft<S>,
    },
    /// Save the log. Answer with [`Event::Saved`].
    Save(StoredLog<S>),
    /// Upload the link. Answer with [`Event::Submitted`] or [`Event::SubmitFailed`].
    Submit(Submission<S>),
    /// The session is complete.
    Done(Synced<S>),
}

/// The result of a [`Command`].
#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum Event<S: Suite> {
    /// The stored log. `None` if nothing is stored.
    Loaded(Option<StoredLog<S>>),
    /// The log as served.
    Fetched {
        /// What the server answered.
        fetched: Fetched<S>,
        /// The current time.
        now: DateTime<Utc>,
    },
    /// The signed link.
    Signed(Submission<S>),
    /// The log was saved.
    Saved,
    /// The server answered the upload.
    Submitted(SubmitOutcome),
    /// It is unknown whether the server stored the link.
    SubmitFailed,
}

/// One pull or append on the log of one actor, without I/O. The same events always produce the
/// same commands.
///
/// ```text
///  pull:    Load -> Fetch -> Save -> Done
///                              | a link is pending
///                              +-> Submit -> Save -> Done
///
///  append:  Load -> Fetch -> Save -> Sign -> Save -> Submit -> Save -> Done
///
///  After a refused upload, both fetch again to see whether the link is on the log.
/// ```
///
/// A session that returned an error accepts no further events.
#[derive(Debug)]
pub struct Session<S: Suite> {
    actor: ActorId,
    anchor: Anchor,
    registry: Arc<Registry>,
    operation: Operation<S>,
    stage: Stage,
    stored: StoredLog<S>,
    log: Option<TrustLog<S>>,
    /// The log as it will be once the server accepts the pending link.
    extended: Option<(ServedLog<S>, TrustLog<S>)>,
    policy: Option<CentralPolicy<S>>,
    assurance: Assurance,
    /// How the stored log was read, until this session saves another one.
    stored_reader: Option<Reader>,
    /// The time of the last fetch.
    now: DateTime<Utc>,
}

#[derive(Debug)]
enum Operation<S: Suite> {
    Pull,
    /// The draft is taken when it is signed.
    Append(Option<Box<Draft<S>>>),
}

#[derive(Debug)]
enum Stage {
    Loading,
    Fetching(Attempt),
    Saving(Next),
    Signing,
    Submitting,
    Finished,
}

#[derive(Clone, Copy, Debug)]
enum Attempt {
    First,
    After(Refusal),
}

/// Why the server did not accept the pending link.
#[derive(Clone, Copy, Debug)]
enum Refusal {
    Conflict,
    Rejected,
}

/// What follows a save.
#[derive(Debug)]
enum Next {
    Sign,
    Submit,
    Finish(Result<Outbox, SessionError>),
}

/// How the pending link relates to the served log.
enum Pending {
    /// There is no pending link.
    None,
    /// The link is on the log.
    Published(Message),
    /// The position of the link is free.
    Open(Message),
    /// Another link is at the position.
    Overtaken(Message),
}

impl<S: Suite> Session<S> {
    /// Starts reading a log. Uploads the pending link, if there is one.
    pub fn pull(
        actor: ActorId,
        reader: Reader,
        anchor: Anchor,
        registry: Arc<Registry>,
    ) -> (Self, Command<S>) {
        Self::start(actor, reader, anchor, registry, Operation::Pull)
    }

    /// Starts appending to the actor's own log. A log that was read before is read the same way
    /// again. A new log is read sparsely, and must have a link signed by `signer`.
    pub fn append(
        actor: ActorId,
        draft: Draft<S>,
        signer: Thumbprint,
        registry: Arc<Registry>,
    ) -> Result<(Self, Command<S>), SessionError> {
        if !draft.has_matching_key() {
            return Err(SessionError::KeyMismatch);
        }

        let reader = Reader {
            replay: Replay::Sparse {
                types: BTreeSet::new(),
            },
            entitlement: Visibility::Private,
        };
        let operation = Operation::Append(Some(Box::new(draft)));
        let anchor = Anchor::SignedBy(vec![signer]);
        Ok(Self::start(actor, reader, anchor, registry, operation))
    }

    /// Compares the log with a central log.
    pub fn with_central_log(self, policy: CentralPolicy<S>) -> Self {
        Self {
            policy: Some(policy),
            ..self
        }
    }

    fn start(
        actor: ActorId,
        reader: Reader,
        anchor: Anchor,
        registry: Arc<Registry>,
        operation: Operation<S>,
    ) -> (Self, Command<S>) {
        let session = Self {
            actor,
            anchor,
            registry,
            operation,
            stage: Stage::Loading,
            stored: StoredLog {
                pin: None,
                served: ServedLog::default(),
                reader,
                pending: None,
                central: None,
            },
            log: None,
            extended: None,
            policy: None,
            assurance: Assurance::NotChecked,
            stored_reader: None,
            now: DateTime::UNIX_EPOCH,
        };
        (session, Command::Load)
    }

    /// Returns the command that follows `event`.
    pub fn step(&mut self, event: Event<S>) -> Result<Command<S>, SessionError> {
        let stage = mem::replace(&mut self.stage, Stage::Finished);

        match (stage, event) {
            (Stage::Loading, Event::Loaded(stored)) => {
                self.restore(stored);
                Ok(self.fetch(Attempt::First))
            }
            (Stage::Fetching(attempt), Event::Fetched { fetched, now }) => {
                self.now = now;
                self.receive(fetched, attempt)
            }
            (Stage::Saving(next), Event::Saved) => self.proceed(next),
            (Stage::Signing, Event::Signed(submission)) => self.hold(submission),
            (Stage::Submitting, Event::Submitted(outcome)) => self.conclude(outcome),
            (Stage::Submitting, Event::SubmitFailed) => self.leave_pending(),
            _ => Err(SessionError::UnexpectedEvent),
        }
    }

    fn restore(&mut self, stored: Option<StoredLog<S>>) {
        let Some(stored) = stored else {
            return;
        };

        let reader = match self.operation {
            Operation::Pull => self.stored.reader.clone(),
            Operation::Append(_) => stored.reader.clone(),
        };
        self.stored_reader = Some(stored.reader.clone());
        self.stored = StoredLog { reader, ..stored };
    }

    fn fetch(&mut self, attempt: Attempt) -> Command<S> {
        self.stage = Stage::Fetching(attempt);
        let stored = self.stored.central.as_ref();
        let policy = self.policy.as_ref();

        Command::Fetch(FetchRequest {
            actor: self.actor,
            replay: self.stored.reader.replay.clone(),
            prove_from: policy.map(|policy| policy.state(stored).proven),
        })
    }

    fn save(&mut self, next: Next) -> Command<S> {
        self.stored_reader = None;
        self.stage = Stage::Saving(next);
        Command::Save(self.stored.clone())
    }

    /// Verifies the served log, and saves it before anything else happens.
    fn receive(
        &mut self,
        fetched: Fetched<S>,
        attempt: Attempt,
    ) -> Result<Command<S>, SessionError> {
        let Fetched { log: served, proof } = fetched;
        let log = self.verify(&served)?;
        if let Err(error) = self.compare(&served, proof.as_ref()) {
            return Ok(self.refuse(error));
        }
        self.set_log(served, log);

        let pending = self.compare_pending()?;
        let next = match (&self.operation, attempt) {
            (Operation::Append(_), Attempt::First) => self.before_signing(pending),
            (_, Attempt::First) => self.before_upload(pending),
            (_, Attempt::After(refusal)) => self.after_refusal(pending, refusal),
        };
        Ok(self.save(next))
    }

    /// Compares the served log with the central log.
    fn compare(
        &mut self,
        served: &ServedLog<S>,
        proof: Option<&EpochProof<S>>,
    ) -> Result<(), CentralLogError> {
        let Some(policy) = &self.policy else {
            return Ok(());
        };

        let mut state = policy.state(self.stored.central.as_ref());
        let result = policy.check(self.actor, &served.links, proof, self.now, &mut state);
        if result.is_err() {
            // The links of a refused log do not count as seen.
            state = CentralState {
                epoch: state.epoch,
                ..policy.state(self.stored.central.as_ref())
            };
        }
        self.stored.central = Some(state);
        match &result {
            Ok(Assurance::Unproven(reason)) => {
                tracing::warn!(actor = ?self.actor, ?reason, "Trust log is not proven");
            }
            Ok(_) => {}
            Err(error) => {
                tracing::error!(actor = ?self.actor, %error, "Trust log contradicts the central log");
            }
        }

        self.assurance = result?;
        Ok(())
    }

    /// Returns why the log is refused, while that is saved.
    pub(super) fn refusal(&self) -> Option<CentralLogError> {
        match self.stage {
            Stage::Saving(Next::Finish(Err(SessionError::CentralLog(error)))) => Some(error),
            _ => None,
        }
    }

    /// Keeps the stored log, but remembers the epoch that contradicts the served one.
    fn refuse(&mut self, error: CentralLogError) -> Command<S> {
        if let Some(reader) = self.stored_reader.take() {
            self.stored.reader = reader;
        }
        self.save(Next::Finish(Err(error.into())))
    }

    fn before_signing(&self, pending: Pending) -> Next {
        // Only a pull can report what happened to the earlier message.
        if !matches!(pending, Pending::None) {
            return Next::Finish(Err(SessionError::Unsettled));
        }

        let Operation::Append(Some(draft)) = &self.operation else {
            return Next::Finish(Err(SessionError::UnexpectedEvent));
        };
        match (draft.as_ref(), &self.log) {
            (Draft::Genesis, Some(_)) => Next::Finish(Err(SessionError::LogExists)),
            (Draft::Message { .. }, None) => Next::Finish(Err(SessionError::LogMissing)),
            _ => Next::Sign,
        }
    }

    fn before_upload(&mut self, pending: Pending) -> Next {
        match pending {
            Pending::None => Next::Finish(Ok(Outbox::Empty)),
            Pending::Published(message) => self.settle(Outbox::Published(message)),
            Pending::Overtaken(message) => self.settle(Outbox::Dropped(message)),
            Pending::Open(message) => {
                let submission = self.stored.pending.as_ref();
                match submission.map(|submission| self.extend(submission)) {
                    Some(Ok(extended)) => {
                        self.extended = Some(extended);
                        Next::Submit
                    }
                    // Readers would reject the link now, for example because the server withholds
                    // the key of its signer.
                    _ => Next::Finish(Ok(Outbox::Pending(message))),
                }
            }
        }
    }

    /// Decides what a refusal means from the log fetched after it. An earlier attempt may have
    /// stored the link.
    fn after_refusal(&mut self, pending: Pending, refusal: Refusal) -> Next {
        let outbox = match (pending, refusal) {
            (Pending::None, _) => Outbox::Empty,
            (Pending::Published(message), _) => Outbox::Published(message),
            (Pending::Overtaken(message), _) | (Pending::Open(message), Refusal::Rejected) => {
                Outbox::Dropped(message)
            }
            (Pending::Open(message), Refusal::Conflict) => Outbox::Pending(message),
        };

        let error = match (&self.operation, &outbox, refusal) {
            (Operation::Pull, _, _) | (_, Outbox::Empty | Outbox::Published(_), _) => None,
            (_, Outbox::Pending(_), _) => Some(SessionError::Unconfirmed),
            (_, Outbox::Dropped(_), Refusal::Conflict) => Some(SessionError::Conflict),
            (_, Outbox::Dropped(_), Refusal::Rejected) => Some(SessionError::Rejected),
        };

        let next = match outbox {
            Outbox::Pending(_) => Next::Finish(Ok(outbox)),
            _ => self.settle(outbox),
        };
        match error {
            Some(error) => Next::Finish(Err(error)),
            None => next,
        }
    }

    /// Forgets the pending link.
    fn settle(&mut self, outbox: Outbox) -> Next {
        self.stored.pending = None;
        Next::Finish(Ok(outbox))
    }

    fn proceed(&mut self, next: Next) -> Result<Command<S>, SessionError> {
        match next {
            Next::Sign => {
                let Operation::Append(draft) = &mut self.operation else {
                    return Err(SessionError::UnexpectedEvent);
                };
                let draft = *draft.take().ok_or(SessionError::UnexpectedEvent)?;

                self.stage = Stage::Signing;
                Ok(Command::Sign {
                    log: self.log.clone(),
                    draft,
                })
            }
            Next::Submit => {
                let submission = self
                    .stored
                    .pending
                    .clone()
                    .ok_or(SessionError::UnexpectedEvent)?;

                self.stage = Stage::Submitting;
                Ok(Command::Submit(submission))
            }
            Next::Finish(result) => Ok(Command::Done(Synced {
                outbox: result?,
                log: self.log.take(),
                assurance: self.assurance,
            })),
        }
    }

    /// Saves the signed link before it is uploaded, so that it is not signed twice.
    fn hold(&mut self, submission: Submission<S>) -> Result<Command<S>, SessionError> {
        self.extended = Some(self.extend(&submission)?);
        self.stored.pending = Some(submission);
        Ok(self.save(Next::Submit))
    }

    fn conclude(&mut self, outcome: SubmitOutcome) -> Result<Command<S>, SessionError> {
        match outcome {
            SubmitOutcome::Accepted => {
                let message = self.pending_message()?;
                let (served, log) = self.extended.take().ok_or(SessionError::UnexpectedEvent)?;
                if let Some(state) = &mut self.stored.central {
                    state.note_links(&served.links, self.now);
                }
                self.set_log(served, Some(log));

                let next = self.settle(Outbox::Published(message));
                Ok(self.save(next))
            }
            SubmitOutcome::Conflict => Ok(self.fetch(Attempt::After(Refusal::Conflict))),
            SubmitOutcome::Rejected => Ok(self.fetch(Attempt::After(Refusal::Rejected))),
        }
    }

    fn leave_pending(&mut self) -> Result<Command<S>, SessionError> {
        match self.operation {
            Operation::Pull => {
                let message = self.pending_message()?;
                self.proceed(Next::Finish(Ok(Outbox::Pending(message))))
            }
            Operation::Append(_) => Err(SessionError::Unconfirmed),
        }
    }

    fn set_log(&mut self, served: ServedLog<S>, log: Option<TrustLog<S>>) {
        self.stored.pin = log.as_ref().map(TrustLog::head);
        self.stored.served = served;
        self.log = log;
    }

    /// Compares the pending link with the served log.
    fn compare_pending(&self) -> Result<Pending, SessionError> {
        let Some(pending) = &self.stored.pending else {
            return Ok(Pending::None);
        };

        let message = self.pending_message()?;
        let sequence = pending
            .link
            .sequence()
            .and_then(|sequence| usize::try_from(sequence).ok())
            .ok_or(SessionError::InvalidPending)?;

        Ok(match self.stored.served.links.get(sequence) {
            None => Pending::Open(message),
            Some(link) if link.outer == pending.link.outer => Pending::Published(message),
            Some(_) => Pending::Overtaken(message),
        })
    }

    fn pending_message(&self) -> Result<Message, SessionError> {
        self.stored
            .pending
            .as_ref()
            .and_then(|pending| Message::of(&pending.link))
            .ok_or(SessionError::InvalidPending)
    }

    /// Verifies the log with the submission as its last link. The log without it was verified
    /// before, so it needs no anchor.
    fn extend(
        &self,
        submission: &Submission<S>,
    ) -> Result<(ServedLog<S>, TrustLog<S>), VerifyError> {
        let mut served = self.stored.served.clone();
        served.links.push(submission.link.clone());
        served.keys.extend(submission.new_key.clone());

        let log = verify_links(
            self.actor,
            &served,
            &self.stored.reader,
            &self.registry,
            self.stored.pin,
            Anchor::FirstContact,
        )?;
        Ok((served, log))
    }

    fn verify(&self, served: &ServedLog<S>) -> Result<Option<TrustLog<S>>, VerifyError> {
        verify_served(
            self.actor,
            served,
            &self.stored.reader,
            &self.registry,
            self.stored.pin,
            self.anchor.clone(),
        )
    }
}

/// Verifies a log that may not exist. It must exist if there is a pin.
pub(super) fn verify_served<S: Suite>(
    actor: ActorId,
    served: &ServedLog<S>,
    reader: &Reader,
    registry: &Registry,
    pin: Option<Pin>,
    anchor: Anchor,
) -> Result<Option<TrustLog<S>>, VerifyError> {
    if served.links.is_empty() && pin.is_none() {
        return Ok(None);
    }
    if served.links.is_empty() {
        return Err(VerifyError {
            sequence: 0,
            reason: VerifyErrorReason::PinMismatch,
        });
    }

    verify_links(actor, served, reader, registry, pin, anchor).map(Some)
}

fn verify_links<S: Suite>(
    actor: ActorId,
    served: &ServedLog<S>,
    reader: &Reader,
    registry: &Registry,
    pin: Option<Pin>,
    anchor: Anchor,
) -> Result<TrustLog<S>, VerifyError> {
    // A key that cannot be decoded fails verification only if it signed a link.
    let keys: Vec<S::VerifyingKey> = served
        .keys
        .iter()
        .filter_map(|key| S::decode_key(key))
        .collect();
    let links: &[EncodedLink<S>] = &served.links;

    Verifier {
        actor,
        registry,
        keys: &keys,
        entitlement: reader.entitlement,
        pin,
        anchor,
    }
    .verify(links, reader.replay.clone())
}
