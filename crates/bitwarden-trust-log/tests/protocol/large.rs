//! A system with thousands of users in organizations, over two days.
//!
//! ```text
//!  every hour:  users sign up, join and leave organizations, and rotate keys
//!               organizations add and remove members, and share keys with them
//!               auditors sign the epoch of the hour
//!               users read the logs of organizations and other users
//! ```
//!
//! The complete system is not part of the normal test run. It prints sizes and times:
//!
//! `cargo test -p bitwarden-trust-log --test protocol thousands -- --ignored --nocapture`

use std::{
    future::Future,
    num::NonZero,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use bitwarden_central_log::SignedEpoch;
use bitwarden_crypto::{CoseSerializable, CoseSign1Bytes, KeyStore};
use bitwarden_trust_log::{
    ActorId, ActorKind, Message, Replay,
    sync::{Assurance, FetchRequest, Fetched, SessionError, SyncError, UnprovenReason},
};
use rand::{RngExt, SeedableRng, seq::SliceRandom};
use rand_chacha::ChaCha8Rng;
use uuid::Uuid;

use crate::{
    client::{Client, FIRST_KEY, SECOND_KEY, account_keys},
    common::{SimIds, SimSigningKey},
    messages::{
        ADD_MEMBER, JOIN_TEAM, LEAVE_TEAM, REMOVE_MEMBER, SET_SECURITY_FLAG, SHARE_KEY, message,
    },
    network::{HONEST_VIEW, MAX_AGE, Network, View},
    observations::Observations,
};

const HOURS: usize = 48;
/// Every user signs up in this time.
const SIGN_UP_HOURS: usize = 24;

/// The probabilities of what a user does in an hour.
const SETS_FLAG: f64 = 0.08;
const ROTATES_KEY: f64 = 0.006;
const LEAVES: f64 = 0.003;
/// Both devices of the user write at the same time.
const WRITES_TWICE: f64 = 0.005;

/// The size of an entry in a proposal.
const ENTRY_SIZE: usize = 64;

struct Scale {
    users: usize,
    organizations: usize,
    reads_per_hour: usize,
    /// How many devices are shown a fork at the end.
    victims: usize,
}

const SMALL: Scale = Scale {
    users: 200,
    organizations: 4,
    reads_per_hour: 80,
    victims: 50,
};
const LARGE: Scale = Scale {
    users: 5_000,
    organizations: 100,
    reads_per_hour: 2_000,
    victims: 500,
};

struct User {
    actor: ActorId,
    keys: KeyStore<SimIds>,
    devices: [Client; 2],
    key: SimSigningKey,
    organization: usize,
    membership: Membership,
    rng: ChaCha8Rng,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Membership {
    None,
    Joined,
    Left,
}

struct Organization {
    actor: ActorId,
    admin: Client,
    /// What members asked for in the last hour.
    requests: Vec<(u64, Membership)>,
}

fn actor(kind: ActorKind, id: usize) -> ActorId {
    ActorId {
        kind,
        id: Uuid::from_u128(id as u128),
    }
}

impl User {
    fn new(network: &Network, id: usize, organizations: usize) -> Self {
        let keys = account_keys();
        Self {
            actor: actor(ActorKind::User, id),
            devices: [Client::new(network, &keys), Client::new(network, &keys)],
            keys,
            key: FIRST_KEY,
            organization: id % organizations,
            membership: Membership::None,
            rng: ChaCha8Rng::seed_from_u64(id as u64),
        }
    }

    /// Writes to the user's log. Returns what the organization has to do.
    async fn act(&mut self, hour: usize) -> Option<Membership> {
        let device = self.rng.random_range(0..self.devices.len());
        let client = &self.devices[device];
        let organization = self.organization as u64;

        if self.membership == Membership::None {
            client.create(self.actor).await.unwrap();
            self.append(device, message(JOIN_TEAM, organization)).await;
            self.membership = Membership::Joined;
            return Some(Membership::Joined);
        }

        if self.rng.random_bool(SETS_FLAG) {
            self.append(device, message(SET_SECURITY_FLAG, hour as u64))
                .await;
        }
        if self.key == FIRST_KEY && self.rng.random_bool(ROTATES_KEY) {
            client.add_key(self.actor).await.unwrap();
            self.key = SECOND_KEY;
            self.devices[1 - device]
                .revoke_key(self.actor)
                .await
                .unwrap();
        }
        if self.rng.random_bool(WRITES_TWICE) {
            self.write_twice().await;
        }
        if self.membership == Membership::Joined && self.rng.random_bool(LEAVES) {
            self.append(device, message(LEAVE_TEAM, organization)).await;
            self.membership = Membership::Left;
            return Some(Membership::Left);
        }
        None
    }

    async fn append(&self, device: usize, message: Message) {
        let client = &self.devices[device];
        client
            .append_as(self.actor, message, self.key)
            .await
            .unwrap();
    }

    /// The device that comes second tries again.
    async fn write_twice(&self) {
        let write = async |device: usize| {
            let message = message(SET_SECURITY_FLAG, device as u64);
            let client = &self.devices[device];
            let result = client
                .append_as(self.actor, message.clone(), self.key)
                .await;
            match result {
                Ok(_) => {}
                Err(SyncError::Session(SessionError::Conflict)) => {
                    self.append(device, message).await;
                }
                Err(error) => panic!("Unexpected error {error}"),
            }
        };
        tokio::join!(write(0), write(1));
    }
}

impl Organization {
    fn new(network: &Network, id: usize) -> Self {
        Self {
            actor: actor(ActorKind::Organization, id),
            admin: Client::new(network, &account_keys()),
            requests: Vec::new(),
        }
    }

    async fn act(&mut self) {
        for (member, request) in self.requests.drain(..) {
            let types = match request {
                Membership::Joined => vec![ADD_MEMBER, SHARE_KEY],
                _ => vec![REMOVE_MEMBER],
            };
            for message_type in types {
                let message = message(message_type, member);
                self.admin.append(self.actor, message).await.unwrap();
            }
        }
    }
}

/// Runs `task` for every item, on every core.
fn in_parallel<T: Send, R: Send>(
    items: &mut [T],
    task: impl AsyncFn(&mut T) -> R + Sync,
) -> Vec<R> {
    let threads = thread::available_parallelism().map_or(1, NonZero::get);
    let size = items.len().div_ceil(threads).max(1);

    thread::scope(|scope| {
        let workers: Vec<_> = items
            .chunks_mut(size)
            .map(|chunk| {
                scope.spawn(|| {
                    run(async {
                        let mut results = Vec::with_capacity(chunk.len());
                        for item in chunk {
                            results.push(task(item).await);
                        }
                        results
                    })
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect()
    })
}

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

#[derive(Default)]
struct Report {
    writing: Duration,
    auditing: Duration,
    reading: Duration,
    reads: usize,
}

#[test]
fn hundreds_of_users() {
    simulate(&SMALL);
}

#[test]
#[ignore = "Takes minutes of CPU time"]
fn thousands_of_users() {
    simulate(&LARGE);
}

fn simulate(scale: &Scale) {
    let network = Network::new();
    let observations = Observations::default();
    let mut report = Report::default();
    let mut rng = ChaCha8Rng::seed_from_u64(1);

    let mut ids: Vec<usize> = (0..scale.users).collect();
    let mut users = in_parallel(&mut ids, async |id| {
        User::new(&network, *id, scale.organizations)
    });
    let mut organizations: Vec<_> = (0..scale.organizations)
        .map(|id| Organization::new(&network, id))
        .collect();
    in_parallel(&mut organizations, async |organization| {
        organization.admin.create(organization.actor).await.unwrap();
    });
    run(network.next_epoch());

    let mut fork = HONEST_VIEW;
    for hour in 0..HOURS {
        if hour + 1 == HOURS {
            fork = network.server.fork();
        }

        let start = Instant::now();
        let signed_up = scale.users.min(scale.users * (hour + 1) / SIGN_UP_HOURS);
        let requests = in_parallel(&mut users[..signed_up], async |user| user.act(hour).await);
        for (id, request) in requests.into_iter().enumerate() {
            let organization = &mut organizations[id % scale.organizations];
            let request = request.map(|request| (id as u64, request));
            organization.requests.extend(request);
        }
        in_parallel(&mut organizations, async |organization| {
            organization.act().await;
        });
        report.writing += start.elapsed();

        let start = Instant::now();
        run(network.next_epoch());
        report.auditing += start.elapsed();

        let start = Instant::now();
        let (readers, _) = users[..signed_up].partial_shuffle(&mut rng, scale.reads_per_hour);
        in_parallel(readers, async |reader| {
            let id = reader.rng.random_range(0..signed_up);
            let actor = match reader.rng.random_bool(0.5) {
                true => actor(ActorKind::Organization, reader.organization),
                false => actor(ActorKind::User, id),
            };
            let device = reader.rng.random_range(0..reader.devices.len());
            read(&network, &reader.devices[device], actor, &observations).await;
        });
        report.reads += scale.reads_per_hour.min(signed_up);
        report.reading += start.elapsed();
        // The position of a user is its id.
        users.sort_by_key(|user| user.actor.id);
    }

    in_parallel(&mut users, async |user| {
        for device in &user.devices {
            read(&network, device, user.actor, &observations).await;
        }
    });
    print_report(&network, &report);
    attack(&network, fork, &mut users[..scale.victims]);
}

/// Reads a log, which must be proven completely.
async fn read(network: &Network, client: &Client, actor: ActorId, observations: &Observations) {
    let assurance = client.check(actor).await.unwrap();
    let length = network.server.read()[HONEST_VIEW].links(actor).len() as u64;
    assert!(
        matches!(assurance, Assurance::Proven { links, .. } if links == length),
        "{assurance:?} of {length}"
    );

    let stored = client.disk.get(actor).unwrap();
    observations
        .add(actor, assurance, &stored, network.clock.now())
        .unwrap();
}

/// Shows new devices the state from before the last hour, in three ways.
fn attack(network: &Network, fork: usize, users: &mut [User]) {
    let victims = users.len();
    let honest = network.server.views()[HONEST_VIEW].clone();
    let mut changed: Vec<ActorId> = {
        let views = network.server.read();
        let has_changed =
            |actor: &ActorId| honest.links(*actor).len() > views[fork].links(*actor).len();
        honest.actors.keys().copied().filter(has_changed).collect()
    };
    changed.sort_by_key(|actor| (u8::from(actor.kind), actor.id));
    assert!(!changed.is_empty());
    let mut check = |expected: &(dyn Fn(Result<Assurance, SessionError>) -> bool + Sync)| {
        let count = Mutex::new(0);
        in_parallel(&mut *users, async |user| {
            let device = Client::new(network, &user.keys);
            device.show(fork);
            let position = user.rng.random_range(0..changed.len());
            let result = device.check(changed[position]).await;
            *count.lock().unwrap() += usize::from(expected(result));
        });
        count.into_inner().unwrap()
    };

    // Recent epochs with old logs.
    let set_proof = |proof: Option<View>| {
        network.server.views()[fork].tamper = Some(Arc::new(
            move |request: &FetchRequest, mut fetched: Fetched| {
                fetched.proof = proof.as_ref().and_then(|view| view.fetch(request).proof);
                fetched
            },
        ));
    };
    set_proof(Some(honest.clone()));
    let refused = check(&|result| matches!(result, Err(SessionError::CentralLog(_))));
    assert_eq!(refused, victims);

    set_proof(None);
    let missing = Ok(Assurance::Unproven(UnprovenReason::Missing));
    assert_eq!(check(&|result| result == missing), victims);

    // Old epochs with old logs.
    network.server.views()[fork].tamper = None;
    network.clock.advance(MAX_AGE);
    let outdated = Ok(Assurance::Unproven(UnprovenReason::Outdated));
    assert_eq!(check(&|result| result == outdated), victims);
}

fn epoch_size(signed: &SignedEpoch) -> usize {
    let signatures = signed.signatures.iter().map(|signature| {
        let bytes: CoseSign1Bytes = signature.to_cose();
        bytes.as_ref().len()
    });
    signed.epoch.to_bytes().len() + signatures.sum::<usize>()
}

#[allow(clippy::print_stdout)]
fn print_report(network: &Network, report: &Report) {
    let views = network.server.read();
    let view = &views[HONEST_VIEW];
    let links: usize = view.actors.values().map(|actor| actor.links.len()).sum();

    let mut proofs: Vec<usize> = view
        .actors
        .iter()
        .map(|(actor, stored)| {
            let request = FetchRequest {
                actor: *actor,
                replay: Replay::Full,
                // The end of the log, as for a reader that is up to date.
                prove_from: Some(stored.links.len() as u64),
            };
            view.fetch(&request).proof.unwrap().tree.to_bytes().len()
        })
        .collect();
    proofs.sort();
    let audits: Vec<usize> = view
        .central
        .proposals_from(0)
        .iter()
        .map(|proposal| proposal.entries.len() * ENTRY_SIZE + proposal.proof.to_bytes().len())
        .collect();
    let epochs = audits.len();

    println!("links:            {links}");
    println!("logs:             {}", view.actors.len());
    println!("epochs:           {epochs}");
    println!(
        "signed epoch:     {} bytes",
        epoch_size(view.central.published().unwrap())
    );
    println!("proof (median):   {} bytes", proofs[proofs.len() / 2]);
    println!("proof (largest):  {} bytes", proofs[proofs.len() - 1]);
    println!(
        "audit (average):  {} bytes",
        audits.iter().sum::<usize>() / epochs
    );
    println!("audit (largest):  {} bytes", audits.iter().max().unwrap());
    println!("writing:          {:?}", report.writing);
    println!("epochs, 4 audits: {:?}", report.auditing);
    println!(
        "reading:          {:?} for {} reads",
        report.reading, report.reads
    );
}
