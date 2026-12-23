//! A server that keeps every link it receives, serves a random valid state, and answers uploads at
//! random.
//!
//! ```text
//!  devices --links--> [ every branch ever signed ] --random prefix of a branch--> devices
//!                                                  --random outcome------------->
//! ```

use std::collections::{HashMap, HashSet};

use super::*;

const SEEDS: u64 = 12;
const STEPS: usize = 80;
const DEVICES: usize = 3;

/// How often the server serves the complete branch it served last.
const CONSISTENCY: f64 = 0.6;

struct Liar {
    rng: ChaCha8Rng,
    /// Every state that can be served. Each is validly signed.
    states: Vec<Vec<EncodedLink>>,
    keys: Vec<Vec<u8>>,
    last_served: usize,
    /// The links of each device, in the order they were received.
    received: Vec<Vec<EncodedLink>>,
}

impl Liar {
    fn new(seed: u64) -> Self {
        Self {
            rng: ChaCha8Rng::seed_from_u64(seed),
            states: vec![Vec::new()],
            keys: Vec::new(),
            last_served: 0,
            received: vec![Vec::new(); DEVICES],
        }
    }

    fn serve(&mut self, replay: &Replay) -> ServedLog {
        if !self.rng.random_bool(CONSISTENCY) {
            self.last_served = self.rng.random_range(0..self.states.len());
        }

        let mut links = self.states[self.last_served].clone();
        if !links.is_empty() {
            let request = match replay {
                Replay::Full => Request::Full,
                Replay::Sparse { types } => Request::Sparse(types.clone()),
            };
            links = crate::server::serve(&links, &request, Visibility::Private);
        }
        ServedLog {
            links,
            keys: self.keys.clone(),
        }
    }

    fn submit(&mut self, device: usize, submission: &Submission) -> Result<SubmitOutcome, String> {
        self.received[device].push(submission.link.clone());
        self.keys.extend(submission.new_key.clone());

        let previous = Outer::parse(&submission.link.outer).previous;
        let parent = self
            .states
            .iter()
            .find(|state| previous == state.last().map_or([0; 32], |link| outer_hash(&link.outer)))
            .unwrap();
        let state = [parent.clone(), vec![submission.link.clone()]].concat();
        self.states.push(state);
        if self.rng.random_bool(CONSISTENCY) {
            self.last_served = self.states.len() - 1;
        }

        match self.rng.random_range(0..6) {
            0..3 => Ok(SubmitOutcome::Accepted),
            3 => Ok(SubmitOutcome::Conflict),
            4 => Ok(SubmitOutcome::Rejected),
            _ => Err("lost".to_string()),
        }
    }
}

struct LiarRemote {
    liar: Shared<Liar>,
    device: usize,
}

#[async_trait::async_trait]
impl SyncRemote<TestSuite> for LiarRemote {
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, RemoteError> {
        Ok(Fetched {
            log: self.liar.get().serve(&request.replay),
            proof: None,
        })
    }

    async fn submit(
        &self,
        _: ActorId,
        submission: &Submission,
    ) -> Result<SubmitOutcome, RemoteError> {
        let result = self.liar.get().submit(self.device, submission);
        result.map_err(RemoteError::new)
    }
}

/// What must hold for one device, whatever the server does.
struct Observer {
    engine: SyncEngine<LiarRemote, SimStorage>,
    storage: Shared<Option<StoredLog>>,
    chain: Vec<Vec<u8>>,
    /// Links the device was told are on the log.
    published: Vec<Vec<u8>>,
    /// Links the device was told are not on the log.
    released: HashSet<Vec<u8>>,
}

impl Observer {
    fn new(device: usize, liar: &Shared<Liar>, clock: Clock) -> Self {
        let storage = Shared::<Option<StoredLog>>::default();
        let remote = LiarRemote {
            liar: liar.clone(),
            device,
        };
        let local = SimStorage {
            log: storage.clone(),
            faults: Shared::default(),
        };

        Self {
            engine: SyncEngine::new(remote, local, registry()).with_clock(move || clock.read()),
            storage,
            chain: Vec::new(),
            published: Vec::new(),
            released: HashSet::new(),
        }
    }

    fn record(&mut self, outcome: Told, sent: &[EncodedLink]) {
        let last = || sent.last().unwrap().outer.clone();
        match outcome {
            Told::Nothing => {}
            Told::Published => self.published.push(last()),
            Told::Dropped => {
                self.released.insert(last());
            }
        }
    }

    async fn check(&mut self, sent: &[EncodedLink]) {
        let stored = self.storage.get().clone();
        let served = stored.map(|stored| stored.served).unwrap_or_default();
        let chain: Vec<Vec<u8>> = served.links.iter().map(|link| link.outer.clone()).collect();

        assert!(
            chain.starts_with(&self.chain),
            "The log is never rolled back"
        );
        for link in &self.published {
            assert!(chain.contains(link), "A published link stays on the log");
        }
        self.chain = chain;

        let unique: HashSet<_> = served.links.iter().map(|link| &link.outer).collect();
        assert_eq!(unique.len(), served.links.len());
        let log = self.engine.stored(ACTOR).await.unwrap();
        assert_eq!(log.is_some(), !served.links.is_empty());

        // The device signs again for a position only after it was told that the first link is not
        // on the log.
        let mut signed: HashMap<u64, Vec<&Vec<u8>>> = HashMap::new();
        for link in sent {
            let links = signed
                .entry(Outer::parse(&link.outer).sequence)
                .or_default();
            if !links.contains(&&link.outer) {
                links.push(&link.outer);
            }
        }
        for links in signed.values() {
            let earlier = &links[..links.len() - 1];
            assert!(earlier.iter().all(|link| self.released.contains(*link)));
        }
    }
}

/// What an operation said about the last link of the device.
#[derive(Clone, Copy)]
enum Told {
    Nothing,
    Published,
    Dropped,
}

#[derive(Default)]
struct Totals {
    published: usize,
    dropped: usize,
    refused_logs: usize,
}

/// An error must be one that lies can cause. Every served state is valid, so a log is refused only
/// because it contradicts the pin.
fn told(error: SyncError, totals: &mut Totals) -> Told {
    match error {
        SyncError::Session(SessionError::Verify(error)) => {
            assert_eq!(error.reason, VerifyErrorReason::PinMismatch);
            totals.refused_logs += 1;
            Told::Nothing
        }
        SyncError::Session(SessionError::Conflict | SessionError::Rejected) => Told::Dropped,
        SyncError::Session(
            SessionError::Unconfirmed
            | SessionError::Unsettled
            | SessionError::LogExists
            | SessionError::LogMissing,
        ) => Told::Nothing,
        error => panic!("Unexpected error {error}"),
    }
}

/// Pulls or appends a new message on a random device.
async fn step(
    observer: &Observer,
    rng: &mut ChaCha8Rng,
    message: Message,
    key: &TestKey,
    totals: &mut Totals,
) -> Told {
    if rng.random_bool(0.5) {
        let replay = if rng.random_bool(0.5) {
            Replay::Full
        } else {
            Replay::Sparse {
                types: Default::default(),
            }
        };
        let reader = Reader {
            replay,
            entitlement: Visibility::Private,
        };
        let anchor = Anchor::SignedBy(vec![key.thumbprint()]);
        return match observer.engine.pull(ACTOR, reader, anchor).await {
            Ok(synced) => match synced.outbox {
                Outbox::Empty | Outbox::Pending(_) => Told::Nothing,
                Outbox::Published(_) => Told::Published,
                Outbox::Dropped(_) => Told::Dropped,
            },
            Err(error) => told(error, totals),
        };
    }

    let draft = if observer.chain.is_empty() {
        Draft::Genesis
    } else {
        Draft::Message {
            message,
            new_key: None,
        }
    };
    match observer.engine.append(ACTOR, draft, key).await {
        Ok(_) => Told::Published,
        Err(error) => told(error, totals),
    }
}

#[tokio::test]
async fn devices_survive_any_lie() {
    let mut totals = Totals::default();

    for seed in 0..SEEDS {
        let account = Account::new();
        let liar = Shared(Arc::new(Mutex::new(Liar::new(seed))));
        let mut rng = ChaCha8Rng::seed_from_u64(SEEDS + seed);
        let mut observers: Vec<_> = (0..DEVICES)
            .map(|device| Observer::new(device, &liar, account.clock.clone()))
            .collect();

        for id in 0..STEPS {
            let device = rng.random_range(0..DEVICES);
            let observer = &mut observers[device];
            let message = flag(u8::try_from(id).unwrap());

            let told = step(
                observer,
                &mut rng,
                message,
                &account.keys[FIRST_KEY],
                &mut totals,
            )
            .await;
            match told {
                Told::Nothing => {}
                Told::Published => totals.published += 1,
                Told::Dropped => totals.dropped += 1,
            }
            let sent = liar.get().received[device].clone();
            observer.record(told, &sent);
            observer.check(&sent).await;
        }
    }

    assert!(totals.published > 0 && totals.dropped > 0 && totals.refused_logs > 0);
}
