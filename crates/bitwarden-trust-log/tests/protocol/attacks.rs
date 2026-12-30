//! A server that lies, and auditors that help it.
//!
//! Every attack of the server is refused if the server gives a proof, and causes a warning if it
//! does not. The scenarios under "Not prevented" assert that the attack succeeds.

use std::sync::{Arc, atomic::Ordering};

use bitwarden_trust_log::protocol::{
    central::{AuditError, LogId, Progress},
    log::{ActorId, ActorKind},
    sync::{Assurance, CentralLogError, SessionError, SyncError, UnprovenReason, entry_key},
};
use chrono::TimeDelta;
use rand::{RngExt, SeedableRng, seq::IndexedRandom};
use rand_chacha::ChaCha8Rng;
use uuid::Uuid;

use crate::{
    client::{AccountKeys, Client, account_keys, refused},
    common::{CentralLog, EpochProof, SignedEpoch, suite::TestSuite},
    messages::{JOIN_TEAM, SET_SECURITY_FLAG, message},
    network::{
        AUDITORS, Conduct, EPOCH_INTERVAL, HONEST_VIEW, LOG_ID, MAX_AGE, MAX_DELAY, Network,
    },
    observations::{Disagreement, Observations},
};

type Change = Box<dyn Fn(&mut EpochProof) + Send + Sync>;

const OTHER_LOG_ID: LogId = LogId::from_bytes([2; 16]);
/// The number of links of the log in [`Scene`].
const LENGTH: u64 = 3;

fn user(id: u128) -> ActorId {
    ActorId {
        kind: ActorKind::User,
        id: Uuid::from_u128(id),
    }
}

/// A user with a proven log of three links.
struct Scene {
    network: Network,
    actor: ActorId,
    keys: AccountKeys,
    owner: Client,
}

impl Scene {
    async fn new() -> Self {
        let network = Network::new();
        let actor = user(1);
        let keys = account_keys(actor);
        let owner = Client::new(&network, &keys);

        owner.create(actor).await.unwrap();
        owner.append(actor, message(JOIN_TEAM, 1)).await.unwrap();
        owner.append(actor, message(JOIN_TEAM, 2)).await.unwrap();
        network.next_epoch().await;
        assert_eq!(proven(owner.check(actor).await), LENGTH);

        Self {
            network,
            actor,
            keys,
            owner,
        }
    }

    /// Returns a new device of the user, which is shown `view`.
    fn device(&self, view: usize) -> Client {
        let device = Client::new(&self.network, &self.keys);
        device.show(view);
        device
    }

    /// Forks the server. The fork misses the links from `length` on, but still has the epochs.
    fn fork_with(&self, length: usize) -> usize {
        let fork = self.network.server.fork();
        self.network.server.views()[fork].truncate(self.actor, length);
        fork
    }

    fn withhold_proofs(&self, view: usize) {
        self.network.server.views()[view].tamper = Some(Arc::new(|_, mut fetched| {
            fetched.proof = None;
            fetched
        }));
    }

    /// Changes every proof of the honest view.
    fn tamper(&self, change: impl Fn(&mut EpochProof) + Send + Sync + 'static) -> usize {
        let fork = self.network.server.fork();
        self.network.server.views()[fork].tamper = Some(Arc::new(move |_, mut fetched| {
            fetched.proof.iter_mut().for_each(&change);
            fetched
        }));
        fork
    }

    fn proof(&self) -> EpochProof {
        let views = self.network.server.views();
        let keys: Vec<_> = (0..=LENGTH)
            .map(|sequence| entry_key::<TestSuite>(self.actor, sequence))
            .collect();
        views[HONEST_VIEW].central.prove(&keys).unwrap()
    }
}

fn proven(result: Result<Assurance, SessionError>) -> u64 {
    match result {
        Ok(Assurance::Proven { links, .. }) => links,
        other => panic!("Not proven: {other:?}"),
    }
}

fn unproven(reason: UnprovenReason) -> Result<Assurance, SessionError> {
    Ok(Assurance::Unproven(reason))
}

fn session_error<T: std::fmt::Debug>(result: Result<T, SyncError>) -> SessionError {
    match result {
        Err(SyncError::Session(error)) => error,
        other => panic!("Unexpected result {other:?}"),
    }
}

/// Downgrade: a hidden log looks like an actor without a log.
#[tokio::test]
async fn hidden_log() {
    let scene = Scene::new().await;
    let fork = scene.fork_with(0);
    let hidden = CentralLogError::HiddenLink(0);
    assert_eq!(scene.device(fork).check(scene.actor).await, refused(hidden));

    scene.withhold_proofs(fork);
    let synced = scene.device(fork).pull(scene.actor).await.unwrap();
    assert_eq!(synced.log, None);
    assert_eq!(
        synced.assurance,
        Assurance::Unproven(UnprovenReason::Missing)
    );
}

/// An actor without a log is proven to have none.
#[tokio::test]
async fn absent_log() {
    let scene = Scene::new().await;
    let device = scene.device(HONEST_VIEW);

    let synced = device.pull(user(2)).await.unwrap();
    assert_eq!(synced.log, None);
    assert_eq!(proven(Ok(synced.assurance)), 0);
}

/// Downgrade: a new device starts a second log. Rollback: it extends an old one.
#[tokio::test]
async fn extended_old_log() {
    let scene = Scene::new().await;

    for length in 0..LENGTH {
        let fork = scene.fork_with(usize::try_from(length).unwrap());
        let device = scene.device(fork);
        let result = match length {
            0 => device.create(scene.actor).await,
            _ => device.append(scene.actor, message(JOIN_TEAM, 3)).await,
        };

        let hidden = CentralLogError::HiddenLink(length);
        assert_eq!(session_error(result), hidden.into());
        let stored = device.disk.get(scene.actor).unwrap();
        assert_eq!((stored.pin, stored.pending), (None, None));
        let views = scene.network.server.views();
        assert_eq!(views[fork].links(scene.actor).len() as u64, length);
    }

    let fork = scene.fork_with(1);
    scene.withhold_proofs(fork);
    // The central log has another link at this position.
    scene.network.server.views()[fork].is_recording = false;
    let device = scene.device(fork);
    let appended = device.append(scene.actor, message(JOIN_TEAM, 3)).await;
    assert_eq!(
        appended.unwrap().assurance,
        Assurance::Unproven(UnprovenReason::Missing)
    );
}

/// Freeze: a pinned device is served the same state forever.
#[tokio::test]
async fn frozen_log() {
    let scene = Scene::new().await;
    let (actor, network) = (scene.actor, &scene.network);
    let frozen = network.server.fork();
    let victim = scene.device(frozen);
    assert_eq!(proven(victim.check(actor).await), LENGTH);

    let update = message(SET_SECURITY_FLAG, 1);
    scene.owner.append(actor, update).await.unwrap();
    network.next_epoch().await;

    // The old epoch is accepted until it is too old.
    network.clock.advance(MAX_AGE - EPOCH_INTERVAL);
    assert_eq!(proven(victim.check(actor).await), LENGTH);
    network.clock.advance(TimeDelta::milliseconds(1));
    let outdated = unproven(UnprovenReason::Outdated);
    assert_eq!(victim.check(actor).await, outdated);

    // A recent epoch shows that a link is hidden.
    network.next_epoch().await;
    {
        let mut views = network.server.views();
        views[frozen].central = views[HONEST_VIEW].central.clone();
    }
    let hidden = CentralLogError::HiddenLink(LENGTH);
    assert_eq!(victim.check(actor).await, refused(hidden));
}

/// Split view: one position holds two links, each shown to other readers.
#[tokio::test]
async fn split_view() {
    let scene = Scene::new().await;
    let (actor, network) = (scene.actor, &scene.network);
    let fork = network.server.fork();
    let other = scene.device(fork);
    scene
        .owner
        .append(actor, message(JOIN_TEAM, 3))
        .await
        .unwrap();
    other.append(actor, message(JOIN_TEAM, 4)).await.unwrap();

    // The fork has the shorter log at first, so that only the hash of the link shows it.
    network.next_epoch().await;
    assert_eq!(network.publish(fork).await, Progress::Waiting(3));
    assert_eq!(proven(scene.owner.check(actor).await), LENGTH + 1);

    {
        let mut views = network.server.views();
        views[fork].central = views[HONEST_VIEW].central.clone();
    }
    let forked = CentralLogError::ForkedLink(LENGTH);
    assert_eq!(other.check(actor).await, refused(forked));
    assert_eq!(scene.device(fork).check(actor).await, refused(forked));
}

/// The server accepts links, but never adds them to the central log.
#[tokio::test]
async fn missing_entry() {
    let scene = Scene::new().await;
    let (actor, network) = (scene.actor, &scene.network);
    network.server.views()[HONEST_VIEW].is_recording = false;
    let update = message(JOIN_TEAM, 3);
    scene.owner.append(actor, update).await.unwrap();

    let limit = network.clock.now() + MAX_DELAY;
    while network.clock.now() < limit {
        network.next_epoch().await;
        assert_eq!(proven(scene.owner.check(actor).await), LENGTH);
    }
    network.next_epoch().await;
    let overdue = unproven(UnprovenReason::Overdue(LENGTH));
    assert_eq!(scene.owner.check(actor).await, overdue);

    // Adding the link to the central log settles it.
    {
        let mut views = network.server.views();
        let link = views[HONEST_VIEW].links(actor)[LENGTH as usize].clone();
        views[HONEST_VIEW].record(actor, &link);
    }
    network.next_epoch().await;
    assert_eq!(proven(scene.owner.check(actor).await), LENGTH + 1);
}

/// The server adds an entry for a link that the user did not sign. This blocks the user, who
/// notices it.
#[tokio::test]
async fn invented_entry() {
    let scene = Scene::new().await;
    let (new_user, network) = (user(2), &scene.network);
    {
        let mut views = network.server.views();
        let link = views[HONEST_VIEW].links(scene.actor)[0].clone();
        views[HONEST_VIEW].record(new_user, &link);
    }
    network.next_epoch().await;

    let device = Client::new(network, &account_keys(new_user));
    let hidden = CentralLogError::HiddenLink(0);
    assert_eq!(session_error(device.create(new_user).await), hidden.into());
}

/// The server starts its central log again, without the last link. No auditor signs a second epoch
/// 0.
#[tokio::test]
async fn restarted_central_log() {
    let scene = Scene::new().await;
    let (actor, network) = (scene.actor, &scene.network);
    let fork = scene.fork_with(2);
    network.clock.advance(EPOCH_INTERVAL);
    {
        let mut views = network.server.views();
        views[fork].central = CentralLog::new(LOG_ID, network.quorum.clone());
        for link in views[fork].links(actor).to_vec() {
            views[fork].record(actor, &link);
        }
        views[fork].central.propose(network.clock.now());
    }

    for id in 0..AUDITORS {
        let error = network.ask(id, fork).await.unwrap_err();
        assert!(matches!(error, AuditError::Fork(0)));
    }
}

#[tokio::test]
async fn tampered_proofs() {
    let scene = Scene::new().await;
    let valid = scene.proof();
    let check = async |change: Change| {
        let view = scene.tamper(change);
        scene.device(view).check(scene.actor).await
    };
    assert_eq!(proven(check(Box::new(|_| {})).await), LENGTH);

    let other_part = {
        let views = scene.network.server.views();
        let keys = [entry_key::<TestSuite>(user(7), 0)];
        views[HONEST_VIEW].central.prove(&keys).unwrap().tree
    };
    // Its tree says that the actor has no log.
    let other_tree = {
        let mut other = CentralLog::new(LOG_ID, scene.network.quorum.clone());
        other.propose(scene.network.clock.now());
        for id in 0..AUDITORS {
            let hash = other
                .propose(scene.network.clock.now())
                .epoch
                .hash::<TestSuite>();
            other.add_signature(scene.network.sign(id, hash)).unwrap();
        }
        other.prove(&[]).unwrap().tree
    };
    let signature = valid.epoch.signatures[0];
    let changes: [Change; 7] = [
        Box::new(|proof| proof.epoch.signatures.truncate(2)),
        Box::new(move |proof| proof.epoch.signatures = vec![signature; 4]),
        Box::new(|proof| proof.epoch.epoch.timestamp += 1),
        Box::new(|proof| proof.epoch.epoch.number += 1),
        Box::new(|proof| proof.epoch.epoch.log_id = OTHER_LOG_ID),
        // A valid part of the tree, but not the one with the end of the log.
        Box::new(move |proof| proof.tree = other_part.clone()),
        Box::new(move |proof| proof.tree = other_tree.clone()),
    ];
    for (position, change) in changes.into_iter().enumerate() {
        let result = check(change).await;
        assert_eq!(
            result,
            unproven(UnprovenReason::Invalid),
            "change {position}"
        );
    }
}

/// The auditors also watch the central log of another server.
#[tokio::test]
async fn epoch_of_another_log() {
    let scene = Scene::new().await;
    let fork = scene.fork_with(0);
    let mut other = CentralLog::new(OTHER_LOG_ID, scene.network.quorum.clone());
    other.propose(scene.network.clock.now());
    scene.network.server.views()[fork].central = other;

    let mut network = scene.network;
    for auditor in &mut network.auditors {
        auditor.conduct = Conduct::Colluding;
    }
    assert_eq!(network.publish(fork).await, Progress::Published);

    let device = Client::new(&network, &scene.keys);
    device.show(fork);
    let invalid = unproven(UnprovenReason::Invalid);
    assert_eq!(device.check(scene.actor).await, invalid);
}

/// The server goes back to an epoch before the one the device has seen.
#[tokio::test]
async fn older_epoch() {
    let scene = Scene::new().await;
    let old = scene.proof();
    scene.network.next_epoch().await;
    let device = scene.device(HONEST_VIEW);
    assert_eq!(proven(device.check(scene.actor).await), LENGTH);

    let view = scene.tamper(move |proof| *proof = old.clone());
    device.show(view);
    let outdated = unproven(UnprovenReason::Outdated);
    assert_eq!(device.check(scene.actor).await, outdated);
}

/// The server moves to a new central log. The epochs and proven links of the old one do not count.
#[tokio::test]
async fn new_central_log() {
    let mut scene = Scene::new().await;
    let actor = scene.actor;
    let mut central = CentralLog::new(OTHER_LOG_ID, scene.network.quorum.clone());
    central.propose(scene.network.clock.now());
    scene.network.server.views()[HONEST_VIEW].central = central;
    scene.network.log_id = OTHER_LOG_ID;
    for auditor in &mut scene.network.auditors {
        // Stands in for the auditors of the new log.
        auditor.conduct = Conduct::Colluding;
    }

    scene.network.next_epoch().await;
    let disk = scene.owner.disk.clone();
    let device = Client::with_disk(&scene.network, &scene.keys, disk);
    assert_eq!(proven(device.check(actor).await), 0);

    {
        let mut views = scene.network.server.views();
        for link in views[HONEST_VIEW].links(actor).to_vec() {
            views[HONEST_VIEW].record(actor, &link);
        }
    }
    scene.network.next_epoch().await;
    assert_eq!(proven(device.check(actor).await), LENGTH);
}

/// The server shows the older epoch again after a newer one proved that it hides a link.
#[tokio::test]
async fn refusal_is_remembered() {
    let scene = Scene::new().await;
    let (actor, network) = (scene.actor, &scene.network);
    let old = network.server.fork();
    let (pinned, new) = (scene.device(old), scene.device(old));
    assert_eq!(proven(pinned.check(actor).await), LENGTH);
    let stored = pinned.disk.get(actor).unwrap();

    let update = message(SET_SECURITY_FLAG, 1);
    scene.owner.append(actor, update).await.unwrap();
    network.next_epoch().await;
    let hiding = scene.fork_with(LENGTH as usize);
    for device in [&pinned, &new] {
        device.show(hiding);
        let hidden = CentralLogError::HiddenLink(LENGTH);
        // The stored log was read sparsely.
        assert_eq!(session_error(device.read(actor).await), hidden.into());

        device.show(old);
        let outdated = unproven(UnprovenReason::Outdated);
        assert_eq!(device.check(actor).await, outdated);
    }

    let kept = pinned.disk.get(actor).unwrap();
    assert_eq!((kept.pin, kept.reader), (stored.pin, stored.reader));
}

/// A refused log does not say when the links of the real one were first seen.
#[tokio::test]
async fn refused_links_are_not_seen() {
    let network = Network::new();
    let actor = user(1);
    let keys = account_keys(actor);
    let fork = network.server.fork();
    let forger = Client::new(&network, &keys);
    forger.show(fork);
    forger.create(actor).await.unwrap();
    forger.append(actor, message(JOIN_TEAM, 1)).await.unwrap();

    network.clock.advance(TimeDelta::minutes(1));
    let owner = Client::new(&network, &keys);
    owner.create(actor).await.unwrap();
    network.next_epoch().await;
    {
        let mut views = network.server.views();
        views[fork].central = views[HONEST_VIEW].central.clone();
    }
    let reader = Client::new(&network, &keys);
    reader.show(fork);
    let forked = CentralLogError::ForkedLink(0);
    assert_eq!(reader.check(actor).await, refused(forked));

    network.clock.advance(MAX_DELAY);
    network.next_epoch().await;
    owner.append(actor, message(JOIN_TEAM, 2)).await.unwrap();
    reader.show(HONEST_VIEW);
    assert_eq!(proven(reader.check(actor).await), 1);
}

/// The storage fails while a refusal is saved. The device still reports the refusal.
#[tokio::test]
async fn refusal_without_storage() {
    let scene = Scene::new().await;
    let fork = scene.fork_with(1);
    let mut saves = 0;

    for seed in 0..200 {
        let device = scene.device(fork);
        device.faults.set(seed, 0.5);
        let result = device.pull(scene.actor).await;
        device.faults.clear();

        // The save took effect, but was reported as failed, or succeeded.
        if device.disk.get(scene.actor).is_some() {
            let hidden = CentralLogError::HiddenLink(1);
            assert_eq!(session_error(result), hidden.into());
            saves += 1;
        }
    }
    assert!(saves > 0);
}

/// The clock of the device was wrong when it first saw a link.
#[tokio::test]
async fn corrected_clock() {
    let scene = Scene::new().await;
    let (actor, network) = (scene.actor, &scene.network);
    network.server.views()[HONEST_VIEW].is_recording = false;
    network.clock.advance(TimeDelta::days(365));
    let update = message(JOIN_TEAM, 3);
    scene.owner.append(actor, update).await.unwrap();
    network.clock.advance(TimeDelta::days(-365));

    let limit = network.clock.now() + MAX_DELAY + EPOCH_INTERVAL;
    while network.clock.now() <= limit {
        network.next_epoch().await;
        let _ = scene.owner.check(actor).await;
    }
    let overdue = unproven(UnprovenReason::Overdue(LENGTH));
    assert_eq!(scene.owner.check(actor).await, overdue);
}

/// The clock of the device is so slow that it cannot tell whether an epoch is old.
#[tokio::test]
async fn slow_clock() {
    let scene = Scene::new().await;
    let device = scene.device(HONEST_VIEW);
    scene.network.clock.advance(-MAX_AGE);
    assert_eq!(proven(device.check(scene.actor).await), LENGTH);

    scene.network.clock.advance(TimeDelta::milliseconds(-1));
    let outdated = unproven(UnprovenReason::Outdated);
    assert_eq!(device.check(scene.actor).await, outdated);
}

/// An auditor stops after it saved its state, and before it signed. It then never signs another
/// version of the epoch.
#[tokio::test]
async fn auditor_crash() {
    let scene = Scene::new().await;
    let mut network = scene.network;
    let fork = network.server.fork();
    let update = message(JOIN_TEAM, 3);
    scene.owner.append(scene.actor, update).await.unwrap();

    network.clock.advance(EPOCH_INTERVAL);
    let now = network.clock.now();
    for view in [HONEST_VIEW, fork] {
        network.server.views()[view].central.propose(now);
    }
    network.auditors[0]
        .disk
        .crashes
        .store(true, Ordering::Relaxed);
    let error = network.ask(0, HONEST_VIEW).await.unwrap_err();
    assert!(matches!(error, AuditError::Storage(_)));

    network.restart_auditor(0);
    let error = network.ask(0, fork).await.unwrap_err();
    assert!(matches!(error, AuditError::Fork(1)));
    network.ask(0, HONEST_VIEW).await.unwrap();
}

/// Publishes two versions of the central log with the help of dishonest auditors. Returns the
/// progress of each, and whether two readers disagree.
async fn collude(
    dishonest: usize,
) -> (
    [Progress; 2],
    Result<(), Disagreement>,
    Result<Assurance, SessionError>,
) {
    let scene = Scene::new().await;
    let actor = scene.actor;
    let fork = scene.network.server.fork();
    let other = scene.device(fork);
    let update = message(JOIN_TEAM, 3);
    scene.owner.append(actor, update).await.unwrap();
    other.append(actor, message(JOIN_TEAM, 4)).await.unwrap();

    let mut network = scene.network;
    for auditor in &mut network.auditors[..dishonest] {
        auditor.conduct = Conduct::Colluding;
    }
    // The server asks each honest auditor to sign only one of the versions.
    network.clock.advance(EPOCH_INTERVAL);
    let mut progress = [Progress::Waiting(network.quorum.threshold()); 2];
    for (position, view) in [HONEST_VIEW, fork].into_iter().enumerate() {
        network.server.views()[view]
            .central
            .propose(network.clock.now());
        let honest = (dishonest..AUDITORS).filter(|id| id % 2 == position);
        for id in (0..dishonest).chain(honest) {
            let signature = network.ask(id, view).await.unwrap();
            let mut views = network.server.views();
            progress[position] = views[view].central.add_signature(signature).unwrap();
        }
    }

    let observations = Observations::default();
    let mut result = Ok(());
    for client in [&scene.owner, &other] {
        let assurance = client.check(actor).await.unwrap();
        let stored = client.disk.get(actor).unwrap();
        let now = network.clock.now();
        result = result.and(observations.add(actor, assurance, &stored, now));
    }

    // Someone who saw one version is shown the other.
    let witness = Client::new(&network, &scene.keys);
    witness.check(user(9)).await.unwrap();
    witness.show(fork);
    (progress, result, witness.check(user(9)).await)
}

#[tokio::test]
async fn one_dishonest_auditor() {
    let (progress, result, witness) = collude(1).await;

    assert!(progress.contains(&Progress::Waiting(1)));
    assert_eq!(result, Ok(()));
    assert!(witness.is_ok());
}

// Not prevented

/// More dishonest auditors than the quorum allows. Only someone who sees both versions notices.
#[tokio::test]
async fn two_dishonest_auditors() {
    let (progress, result, witness) = collude(2).await;

    assert_eq!(progress, [Progress::Published; 2]);
    assert_eq!(result, Err(Disagreement::Links));
    assert_eq!(witness, refused(CentralLogError::ForkedEpoch(1)));
}

/// A server with one dishonest auditor forks itself and serves random views, with proofs of any
/// epoch. Clients whose logs are proven always agree.
#[tokio::test]
async fn random_lies() {
    const SEEDS: u64 = 12;
    let mut counts = Counts::default();

    for seed in 0..SEEDS {
        lie(seed, &mut counts).await;
    }

    let Counts {
        proven,
        unproven,
        refused,
        forks_published,
    } = counts;
    assert!(proven > 0 && unproven > 0 && refused > 0 && forks_published > 0);
}

#[derive(Default)]
struct Counts {
    proven: usize,
    unproven: usize,
    refused: usize,
    forks_published: usize,
}

async fn lie(seed: u64, counts: &mut Counts) {
    const STEPS: usize = 400;
    const USERS: u128 = 3;
    const DEVICES: usize = 3;

    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut network = Network::new();
    network.auditors[0].conduct = Conduct::Colluding;
    let observations = Observations::default();
    let clients: Vec<(ActorId, Client)> = (0..USERS)
        .flat_map(|id| {
            let keys = account_keys(user(id));
            let network = &network;
            (0..DEVICES).map(move |_| (user(id), Client::new(network, &keys)))
        })
        .collect();
    let mut epochs: Vec<SignedEpoch> = Vec::new();

    for step in 0..STEPS {
        let views = network.server.views().len();
        let view = rng.random_range(0..views);

        match rng.random_range(0..20) {
            0 if views < 4 => {
                let fork = network.server.views()[view].clone();
                network.server.views().push(fork);
            }
            1..4 => {
                network.clock.advance(TimeDelta::minutes(20));
                // Each view is shown to a random selection of auditors.
                let now = network.clock.now();
                network.server.views()[view].central.propose(now);
                for id in 0..AUDITORS {
                    if !rng.random_bool(0.7) {
                        continue;
                    }
                    let Ok(signature) = network.ask(id, view).await else {
                        continue;
                    };
                    let mut views = network.server.views();
                    let central = &mut views[view].central;
                    if central.add_signature(signature) == Ok(Progress::Published) {
                        epochs.push(central.published().unwrap().clone());
                        counts.forks_published += usize::from(view != HONEST_VIEW);
                    }
                }
            }
            4 => {
                // The proofs of one view for the logs of another, or none at all.
                let source = network.server.views()[rng.random_range(0..views)].clone();
                let is_withheld = rng.random_bool(0.3);
                network.server.views()[view].tamper = match rng.random_bool(0.5) {
                    true => None,
                    false => Some(Arc::new(move |request, mut fetched| {
                        let central = source.fetch(request);
                        fetched.proof = central.proof.filter(|_| !is_withheld);
                        fetched
                    })),
                };
            }
            _ => {
                let (owner, client) = clients.choose(&mut rng).unwrap();
                client.show(view);
                if rng.random_bool(0.3) {
                    let _ = client.create(*owner).await;
                    let update = message(JOIN_TEAM, step as u64);
                    let _ = client.append(*owner, update).await;
                }

                let actor = user(rng.random_range(0..USERS));
                let assurance = match client.pull(actor).await {
                    Ok(synced) => synced.assurance,
                    Err(SyncError::Session(SessionError::CentralLog(_))) => {
                        counts.refused += 1;
                        continue;
                    }
                    // The pin already shows the lie.
                    Err(SyncError::Session(_)) => continue,
                    Err(error) => panic!("Unexpected error {error}"),
                };
                match assurance {
                    Assurance::Proven { .. } => counts.proven += 1,
                    _ => counts.unproven += 1,
                }
                let stored = client.disk.get(actor).unwrap();
                let now = network.clock.now();
                let result = observations.add(actor, assurance, &stored, now);
                assert_eq!(result, Ok(()), "seed {seed}, step {step}");
            }
        }
    }

    // No two versions of an epoch were published.
    for (position, first) in epochs.iter().enumerate() {
        for second in &epochs[position..] {
            let (first, second) = (first.epoch, second.epoch);
            assert!(first.number != second.number || first == second);
        }
    }
}
