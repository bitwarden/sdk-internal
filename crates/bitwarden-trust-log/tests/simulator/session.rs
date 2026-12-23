//! Drives sessions by hand, and replays the recorded events.

use std::{collections::BTreeSet, sync::Arc};

use bitwarden_trust_log::protocol::{
    KeyAlgorithm, Suite, Thumbprint,
    log::{AddKeyBody, Anchor, KeyScope, Message, Replay, Visibility},
    sync::{Outbox, Reader, SessionError, SubmitOutcome},
};

use crate::{
    common::{
        Command, Draft, EncodedLink, Event, Fetched, ServedLog, Session, StoredLog, Submission,
        Synced, TrustLog,
        suite::{TestKey, TestSuite},
    },
    server::Request,
    wire,
    world::{SET_FLAG, World, now, registry},
};

const HISTORY_LENGTH: usize = 8;
const PUBLIC: u8 = 0;
const UNKNOWN_ALGORITHM: KeyAlgorithm = KeyAlgorithm(99);

fn message() -> Message {
    Message::Application {
        message_type: SET_FLAG,
        body: vec![1],
    }
}

fn draft() -> Draft {
    Draft::Message {
        message: message(),
        new_key: None,
    }
}

fn full_reader() -> Reader {
    Reader {
        replay: Replay::Full,
        entitlement: Visibility::Private,
    }
}

/// The first key of the log.
fn own_key(world: &World) -> Thumbprint {
    world.keys[0].key.thumbprint()
}

/// Answers commands from a world, and records the events.
struct Driver<'a> {
    world: &'a mut World,
    stored: Option<StoredLog>,
    outcome: SubmitOutcome,
    commands: Vec<String>,
    events: Vec<Event>,
}

impl<'a> Driver<'a> {
    fn new(world: &'a mut World) -> Self {
        Self {
            world,
            stored: None,
            outcome: SubmitOutcome::Accepted,
            commands: Vec::new(),
            events: Vec::new(),
        }
    }

    fn run(&mut self, start: (Session, Command)) -> Result<Synced, SessionError> {
        let (mut session, mut command) = start;

        loop {
            self.commands.push(format!("{command:?}"));
            let event = match command {
                Command::Done(synced) => return Ok(synced),
                command => self.answer(command),
            };
            self.events.push(event.clone());
            command = session.step(event)?;
        }
    }

    fn answer(&mut self, command: Command) -> Event {
        match command {
            Command::Load => Event::Loaded(self.stored.clone()),
            Command::Fetch(request) => {
                let request = match request.replay {
                    Replay::Full => Request::Full,
                    Replay::Sparse { types } => Request::Sparse(types),
                };
                Event::Fetched {
                    fetched: Fetched {
                        log: self.served(&request),
                        proof: None,
                    },
                    now: now(),
                }
            }
            Command::Sign { log, draft } => Event::Signed(self.sign(log.unwrap(), draft)),
            Command::Save(log) => {
                self.stored = Some(log);
                Event::Saved
            }
            Command::Submit(submission) => {
                let pending = self.stored.as_ref().unwrap().pending.as_ref();
                assert_eq!(pending, Some(&submission), "Saved before it is uploaded");

                if self.outcome == SubmitOutcome::Accepted {
                    self.world.server.links.push(submission.link);
                }
                Event::Submitted(self.outcome)
            }
            Command::Done(_) => unreachable!(),
        }
    }

    fn served(&self, request: &Request) -> ServedLog {
        let keys = &self.world.server.keys;

        ServedLog {
            links: self.world.server.serve(request, Visibility::Private),
            keys: keys.iter().map(TestSuite::encode_key).collect(),
        }
    }

    fn sign(&self, mut log: TrustLog, draft: Draft) -> Submission {
        let Draft::Message { message, .. } = draft else {
            unreachable!();
        };
        let signer = self.world.valid_signers()[0].key;
        let link = log
            .append(message, &signer, now(), &self.world.registry)
            .unwrap();

        Submission {
            link,
            new_key: None,
        }
    }
}

fn names(commands: &[String]) -> Vec<&str> {
    commands
        .iter()
        .map(|command| command.split([' ', '(']).next().unwrap())
        .collect()
}

#[test]
fn recorded_events_replay() {
    let mut world = World::with_history(0, HISTORY_LENGTH);
    let own_key = own_key(&world);
    let actor = world.actor;
    let start = || Session::append(actor, draft(), own_key, Arc::new(registry())).unwrap();

    let mut driver = Driver::new(&mut world);
    let synced = driver.run(start()).unwrap();
    assert_eq!(synced.outbox, Outbox::Published(message()));
    assert_eq!(
        names(&driver.commands),
        [
            "Load", "Fetch", "Save", "Sign", "Save", "Submit", "Save", "Done"
        ]
    );

    let (mut session, command) = start();
    let mut replayed = vec![format!("{command:?}")];
    for event in driver.events {
        replayed.push(format!("{:?}", session.step(event).unwrap()));
    }
    assert_eq!(replayed, driver.commands);
}

#[test]
fn pull_commands() {
    let mut world = World::with_history(0, HISTORY_LENGTH);
    let actor = world.actor;
    let start = || {
        Session::pull(
            actor,
            full_reader(),
            Anchor::FirstContact,
            Arc::new(registry()),
        )
    };

    let mut driver = Driver::new(&mut world);
    let synced = driver.run(start()).unwrap();
    assert_eq!(names(&driver.commands), ["Load", "Fetch", "Save", "Done"]);

    let stored = driver.stored.unwrap();
    assert_eq!(stored.pin, Some(synced.log.unwrap().head()));
    assert_eq!(stored.pending, None);
}

/// Every event that does not answer the last command ends the session.
#[test]
fn unexpected_events() {
    let mut world = World::with_history(0, HISTORY_LENGTH);
    let own_key = own_key(&world);
    let actor = world.actor;
    let start = || Session::append(actor, draft(), own_key, Arc::new(registry())).unwrap();

    let mut driver = Driver::new(&mut world);
    driver.run(start()).unwrap();
    let mut events = driver.events;
    events.push(Event::SubmitFailed);

    let kind = |event: &Event| std::mem::discriminant(event);
    let expected = events.len() - 1;
    for position in 0..=expected {
        for wrong in &events {
            let is_answer = position < expected && kind(wrong) == kind(&events[position]);
            let is_failed_submit = matches!(wrong, Event::SubmitFailed)
                && matches!(events[position], Event::Submitted(_));
            if is_answer || is_failed_submit {
                continue;
            }

            let (mut session, _) = start();
            for event in &events[..position] {
                session.step(event.clone()).unwrap();
            }
            let result = session.step(wrong.clone());
            assert_eq!(result.unwrap_err(), SessionError::UnexpectedEvent);

            let result = session.step(events[position].clone());
            assert_eq!(result.unwrap_err(), SessionError::UnexpectedEvent);
        }
    }
}

/// A server that reports a conflict without one is asked only once more.
#[test]
fn false_conflict_ends() {
    let mut world = World::with_history(0, HISTORY_LENGTH);
    let own_key = own_key(&world);
    let actor = world.actor;

    let mut driver = Driver::new(&mut world);
    driver.outcome = SubmitOutcome::Conflict;
    let start = Session::append(actor, draft(), own_key, Arc::new(registry())).unwrap();
    assert_eq!(driver.run(start), Err(SessionError::Unconfirmed));

    driver.commands.clear();
    let start = Session::pull(
        actor,
        full_reader(),
        Anchor::FirstContact,
        Arc::new(registry()),
    );
    let synced = driver.run(start).unwrap();
    assert_eq!(synced.outbox, Outbox::Pending(message()));
    assert_eq!(
        names(&driver.commands),
        ["Load", "Fetch", "Save", "Submit", "Fetch", "Save", "Done"]
    );
}

/// The link the signer returns is verified before it is stored or uploaded.
#[test]
fn bad_signature_is_not_sent() {
    let mut world = World::with_history(0, HISTORY_LENGTH);
    let start =
        Session::append(world.actor, draft(), own_key(&world), Arc::new(registry())).unwrap();

    let mut driver = Driver::new(&mut world);
    let (mut session, mut command) = start;
    while !matches!(command, Command::Sign { .. }) {
        let event = driver.answer(command);
        command = session.step(event).unwrap();
    }

    let Event::Signed(mut submission) = driver.answer(command) else {
        unreachable!();
    };
    submission.link.signature = driver.world.server.links[0].signature;
    let result = session.step(Event::Signed(submission));
    assert!(matches!(result, Err(SessionError::Verify(_))));
}

#[test]
fn unreadable_pending_link() {
    let world = World::with_history(0, HISTORY_LENGTH);
    let mut link = world.server.links[0].clone();
    link.outer = Vec::new();
    link.inner = None;

    assert_invalid_pending(world, link);
}

/// The stored link adds a key with an algorithm that the suite does not define.
#[test]
fn pending_unknown_algorithm() {
    let world = World::with_history(0, HISTORY_LENGTH);
    let key = world.keys[0].key;
    let body = AddKeyBody {
        algorithm: UNKNOWN_ALGORITHM,
        ..AddKeyBody::signature_key::<TestSuite>(&key.to_verifying_key(), KeyScope::Default)
            .unwrap()
    };
    let link = wire::forge(
        &world.server.links,
        wire::ADD_KEY,
        PUBLIC,
        wire::add_key_body(&body, None),
        &key,
    );

    assert_invalid_pending(world, link);
}

/// Pulls with `link` as the stored pending link.
fn assert_invalid_pending(mut world: World, link: EncodedLink) {
    let actor = world.actor;
    let mut driver = Driver::new(&mut world);
    driver.stored = Some(StoredLog {
        pin: None,
        served: ServedLog::default(),
        reader: full_reader(),
        pending: Some(Submission {
            link,
            new_key: None,
        }),
        central: None,
    });

    let start = Session::pull(
        actor,
        full_reader(),
        Anchor::FirstContact,
        Arc::new(registry()),
    );
    assert_eq!(driver.run(start), Err(SessionError::InvalidPending));
}

#[test]
fn new_key_matches_message() {
    let [added, other, unneeded] = [1, 2, 3].map(|number| TestKey::new(number).to_verifying_key());
    let add_key =
        Message::AddKey(AddKeyBody::signature_key::<TestSuite>(&added, KeyScope::Default).unwrap());
    let world = World::new(0);
    let (actor, own_key) = (world.actor, own_key(&world));

    let start = |message: &Message, new_key| {
        let message = message.clone();
        let draft = Draft::Message { message, new_key };
        Session::append(actor, draft, own_key, Arc::new(registry())).map(|_| ())
    };

    let mismatch = Err(SessionError::KeyMismatch);
    assert_eq!(start(&add_key, None), mismatch);
    assert_eq!(start(&add_key, Some(other)), mismatch);
    assert_eq!(start(&message(), Some(unneeded)), mismatch);
    assert_eq!(start(&add_key, Some(added)), Ok(()));
}

/// Appending to a log that was read in full does not reduce what is stored.
#[test]
fn append_keeps_the_reader() {
    let mut world = World::with_history(0, HISTORY_LENGTH);
    let own_key = own_key(&world);
    let actor = world.actor;
    let append = || Session::append(actor, draft(), own_key, Arc::new(registry())).unwrap();

    let mut driver = Driver::new(&mut world);
    driver.run(append()).unwrap();
    let sparse = Replay::Sparse {
        types: BTreeSet::new(),
    };
    assert_eq!(driver.stored.as_ref().unwrap().reader.replay, sparse);

    let pull = Session::pull(
        actor,
        full_reader(),
        Anchor::FirstContact,
        Arc::new(registry()),
    );
    driver.run(pull).unwrap();
    driver.run(append()).unwrap();
    assert_eq!(driver.stored.unwrap().reader, full_reader());
}
