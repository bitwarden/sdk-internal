//! Nobody lies, but requests, storage and auditors fail.

use bitwarden_central_log::Progress;
use bitwarden_trust_log::{
    ActorId, ActorKind,
    sync::{Assurance, SessionError, SyncError, UnprovenReason},
};
use chrono::TimeDelta;
use rand::{RngExt, SeedableRng, seq::IndexedRandom};
use rand_chacha::ChaCha8Rng;
use uuid::Uuid;

use crate::{
    client::{Client, account_keys},
    messages::{JOIN_TEAM, message},
    network::{AUDITORS, Conduct, HONEST_VIEW, Network},
    observations::Observations,
};

const FAULT_PROBABILITY: f64 = 0.1;

/// Failures never look like an attack. Once they stop, everything is proven.
#[tokio::test]
async fn random_faults() {
    const SEEDS: u64 = 8;

    for seed in 0..SEEDS {
        run(seed).await;
    }
}

struct Device {
    owner: ActorId,
    client: Client,
    keys: bitwarden_crypto::KeyStore<crate::common::SimIds>,
}

async fn run(seed: u64) {
    const STEPS: u64 = 300;
    const USERS: u128 = 5;
    const DEVICES: u64 = 2;

    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut network = Network::new();
    let observations = Observations::default();
    let users: Vec<ActorId> = (0..USERS)
        .map(|id| ActorId {
            kind: ActorKind::User,
            id: Uuid::from_u128(id),
        })
        .collect();
    let mut devices = Vec::new();
    for owner in &users {
        let keys = account_keys();
        for _ in 0..DEVICES {
            let client = Client::new(&network, &keys);
            client.faults.set(rng.random(), FAULT_PROBABILITY);
            devices.push(Device {
                owner: *owner,
                client,
                keys: keys.clone(),
            });
        }
    }

    for step in 0..STEPS {
        network.clock.advance(TimeDelta::minutes(5));
        let position = rng.random_range(0..devices.len());

        match rng.random_range(0..10) {
            0 => {
                fail_auditors(&mut network, &mut rng);
                network.publish(HONEST_VIEW).await;
            }
            1 => {
                // The device restarts.
                let device = &mut devices[position];
                let disk = device.client.disk.clone();
                device.client = Client::with_disk(&network, &device.keys, disk);
                device.client.faults.set(rng.random(), FAULT_PROBABILITY);
            }
            2..5 => {
                let Device { owner, client, .. } = &devices[position];
                check_error(client.create(*owner).await);
                check_error(client.append(*owner, message(JOIN_TEAM, step)).await);
            }
            _ => {
                let client = &devices[position].client;
                let actor = *users.choose(&mut rng).unwrap();
                let Some(synced) = check_error(client.pull(actor).await) else {
                    continue;
                };

                client.faults.clear();
                let stored = client.disk.get(actor).unwrap();
                client.faults.set(rng.random(), FAULT_PROBABILITY);
                let now = network.clock.now();
                observations
                    .add(actor, synced.assurance, &stored, now)
                    .unwrap();
                check_reason(synced.assurance);
            }
        }
    }

    recover(&mut network).await;
    for Device { client, .. } in &devices {
        client.faults.clear();
        for actor in &users {
            let assurance = client.check(*actor).await.unwrap();
            let length = network.server.views()[HONEST_VIEW].links(*actor).len() as u64;
            // The pull can upload a link that was left over.
            let Assurance::Proven { links, .. } = assurance else {
                panic!("Not proven: {assurance:?}");
            };
            assert!(length - links <= 1, "{links} of {length} links are proven");
        }
    }

    network.next_epoch().await;
    for Device { client, .. } in &devices {
        for actor in &users {
            let assurance = client.check(*actor).await.unwrap();
            let length = network.server.views()[HONEST_VIEW].links(*actor).len() as u64;
            assert!(matches!(assurance, Assurance::Proven { links, .. } if links == length));
        }
    }
}

/// Takes auditors offline, or lets them crash while they save.
fn fail_auditors(network: &mut Network, rng: &mut ChaCha8Rng) {
    for id in 0..AUDITORS {
        network.auditors[id].conduct = match rng.random_range(0..4) {
            0 => Conduct::Offline,
            _ => Conduct::Honest,
        };
        if rng.random_bool(0.1) {
            let disk = &network.auditors[id].disk;
            disk.crashes
                .store(true, std::sync::atomic::Ordering::Relaxed);
            network.restart_auditor(id);
        }
    }
}

/// Publishes what is waiting, with every auditor.
async fn recover(network: &mut Network) {
    for auditor in &mut network.auditors {
        auditor.conduct = Conduct::Honest;
        auditor
            .disk
            .crashes
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }

    // The first finishes a proposal that was already made.
    network.publish(HONEST_VIEW).await;
    network.clock.advance(TimeDelta::minutes(5));
    assert_eq!(network.publish(HONEST_VIEW).await, Progress::Published);
}

fn check_error<T>(result: Result<T, SyncError>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(SyncError::Remote(_) | SyncError::Storage(_)) => None,
        Err(SyncError::Session(
            SessionError::Conflict
            | SessionError::Unconfirmed
            | SessionError::Unsettled
            | SessionError::LogExists
            | SessionError::LogMissing,
        )) => None,
        Err(error) => panic!("Unexpected error {error}"),
    }
}

fn check_reason(assurance: Assurance) {
    let Assurance::Unproven(reason) = assurance else {
        return;
    };
    let is_expected = matches!(reason, UnprovenReason::Missing | UnprovenReason::Outdated);
    assert!(is_expected, "Unexpected warning {reason:?}");
}
