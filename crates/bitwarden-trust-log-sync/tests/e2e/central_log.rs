//! What a device concludes from the epochs of an honest central log.

use bitwarden_trust_log::{
    Replay, Visibility,
    sync::{Assurance, SyncError, Synced, UnprovenReason},
};
use chrono::TimeDelta;
use data_encoding::BASE64;
use serde_json::Value;

use crate::{
    device::Device,
    emulator::{EPOCH_INTERVAL, Emulator, HONEST_VIEW, MAX_AGE, MAX_DELAY},
    honest::user,
    keys::account_keys,
    messages::{PUBLIC, message},
};

/// Returns how many links are proven.
pub fn proven(result: Result<Synced, SyncError>) -> u64 {
    match result.unwrap().assurance {
        Assurance::Proven { links, .. } => links,
        other => panic!("Not proven: {other:?}"),
    }
}

/// Returns why a log is not proven.
pub fn unproven(result: Result<Synced, SyncError>) -> UnprovenReason {
    match result.unwrap().assurance {
        Assurance::Unproven(reason) => reason,
        other => panic!("Unexpected assurance {other:?}"),
    }
}

#[tokio::test]
async fn proven_after_epoch() {
    let emulator = Emulator::start().await;
    let keys = account_keys();
    let device = Device::new(&emulator, user(1), &keys);
    device.create().await.unwrap();
    device.append(message(PUBLIC, 1)).await.unwrap();
    assert_eq!(unproven(device.pull().await), UnprovenReason::Missing);

    emulator.next_epoch().await;
    let expected = Assurance::Proven {
        links: 2,
        time: emulator.clock.now(),
    };
    assert_eq!(device.pull().await.unwrap().assurance, expected);

    // A new link waits for the next epoch.
    let appended = device.append(message(PUBLIC, 2)).await.unwrap();
    assert_eq!(appended.assurance, expected);
    assert_eq!(device.pull().await.unwrap().assurance, expected);
    emulator.next_epoch().await;
    assert_eq!(proven(device.pull().await), 3);

    let reader = Device::new(&emulator, user(2), &account_keys());
    let read = async |actor| reader.read(actor, Replay::Full, Visibility::Public).await;
    assert_eq!(proven(read(user(1)).await), 3);
    let absent = read(user(3)).await;
    assert_eq!(absent.as_ref().unwrap().log, None);
    assert_eq!(proven(absent), 0);
}

#[tokio::test]
async fn outdated_epoch() {
    let emulator = Emulator::start().await;
    let device = Device::new(&emulator, user(1), &account_keys());
    device.create().await.unwrap();
    emulator.next_epoch().await;

    emulator.clock.advance(MAX_AGE);
    assert_eq!(proven(device.pull().await), 1);
    emulator.clock.advance(TimeDelta::milliseconds(1));
    assert_eq!(unproven(device.pull().await), UnprovenReason::Outdated);

    // The proven state survives a restart.
    let device = device.restart(&emulator);
    emulator.next_epoch().await;
    assert_eq!(proven(device.pull().await), 1);
}

/// The server serves the log with a proof from before the last epoch the device saw.
#[tokio::test]
async fn older_epoch() {
    let emulator = Emulator::start().await;
    let device = Device::new(&emulator, user(1), &account_keys());
    device.create().await.unwrap();
    emulator.next_epoch().await;
    let old = emulator.fork();
    emulator.next_epoch().await;
    assert_eq!(proven(device.pull().await), 1);

    let device = device.restart(&emulator);
    device.connection.show(old);
    assert_eq!(unproven(device.pull().await), UnprovenReason::Outdated);
    device.connection.show(HONEST_VIEW);
    assert_eq!(proven(device.pull().await), 1);
}

/// The server accepted a link, but did not add it to the central log.
#[tokio::test]
async fn missing_entry() {
    let emulator = Emulator::start().await;
    let device = Device::new(&emulator, user(1), &account_keys());
    device.create().await.unwrap();
    emulator.next_epoch().await;

    emulator.change(HONEST_VIEW, |view| view.is_recording = false);
    device.append(message(PUBLIC, 1)).await.unwrap();
    let limit = emulator.clock.now() + MAX_DELAY;
    while emulator.clock.now() < limit {
        emulator.next_epoch().await;
        assert_eq!(proven(device.pull().await), 1);
    }
    emulator.next_epoch().await;
    assert_eq!(unproven(device.pull().await), UnprovenReason::Overdue(1));

    emulator.change(HONEST_VIEW, |view| view.record(user(1), 1));
    emulator.next_epoch().await;
    assert_eq!(proven(device.pull().await), 2);
}

#[tokio::test]
async fn unusable_proof() {
    let emulator = Emulator::start().await;
    let device = Device::new(&emulator, user(1), &account_keys());
    device.create().await.unwrap();
    emulator.next_epoch().await;

    let tampered = emulator.fork();
    device.connection.show(tampered);
    let tamper = |change: fn(&mut Value)| {
        emulator.change(tampered, |view| view.tamper(change));
    };

    tamper(|log| log["proof"] = Value::Null);
    assert_eq!(unproven(device.pull().await), UnprovenReason::Missing);

    // Three signatures are enough, two are not.
    tamper(|log| signatures(log).truncate(3));
    assert_eq!(proven(device.pull().await), 1);
    tamper(|log| signatures(log).truncate(2));
    assert_eq!(unproven(device.pull().await), UnprovenReason::Invalid);

    // The tree of another epoch.
    let old_tree = emulator.change(HONEST_VIEW, |view| {
        view.central.prove(&[]).unwrap().tree.to_bytes()
    });
    device.connection.show(HONEST_VIEW);
    device.append(message(PUBLIC, 1)).await.unwrap();
    emulator.clock.advance(EPOCH_INTERVAL);
    emulator.next_epoch().await;
    let other_tree = emulator.fork();
    emulator.change(other_tree, |view| {
        view.tamper(move |log| {
            log["proof"]["tree"] = BASE64.encode(&old_tree).into();
        });
    });
    device.connection.show(other_tree);
    assert_eq!(unproven(device.pull().await), UnprovenReason::Invalid);
}

fn signatures(log: &mut Value) -> &mut Vec<Value> {
    log["proof"]["signatures"].as_array_mut().unwrap()
}
