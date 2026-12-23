//! The server lies.

use bitwarden_crypto::KeyStore;
use bitwarden_trust_log::{
    Replay, VerifyErrorReason,
    sync::{CentralLogError, SessionError, SyncError, UnprovenReason},
};
use serde_json::Value;

use crate::{
    central::Progress,
    central_log::{proven, unproven},
    device::{Device, messages, refusal, sparse},
    emulator::{Emulator, HONEST_VIEW},
    honest::user,
    keys::{E2eIds, account_keys},
    messages::{PRIVATE, PUBLIC, message},
};

/// The number of links of the log in [`Scene`].
const LENGTH: u64 = 3;

/// A user with a proven log of three links.
struct Scene {
    emulator: Emulator,
    keys: KeyStore<E2eIds>,
    owner: Device,
}

impl Scene {
    async fn new() -> Self {
        let emulator = Emulator::start().await;
        let keys = account_keys();
        let owner = Device::new(&emulator, user(1), &keys);

        owner.create().await.unwrap();
        owner.append(message(PUBLIC, 1)).await.unwrap();
        owner.append(message(PRIVATE, 2)).await.unwrap();
        emulator.next_epoch().await;
        assert_eq!(proven(owner.pull().await), LENGTH);

        Self {
            emulator,
            keys,
            owner,
        }
    }

    /// Returns a new device of the user, which is shown `view`.
    fn device(&self, view: usize) -> Device {
        let device = Device::new(&self.emulator, user(1), &self.keys);
        device.connection.show(view);
        device
    }

    /// Copies the server without the links from `length` on, but with the central log.
    fn fork_at(&self, length: usize) -> usize {
        let fork = self.emulator.fork();
        self.emulator
            .change(fork, |view| view.truncate(user(1), length));
        fork
    }
}

/// Returns where and why the verification of a log failed.
fn verify_error<T: std::fmt::Debug>(result: Result<T, SyncError>) -> (u64, VerifyErrorReason) {
    match refusal(result) {
        SessionError::Verify(error) => (error.sequence, error.reason),
        other => panic!("Unexpected error {other:?}"),
    }
}

/// A device refuses a log that misses links it has seen, also without a proof.
#[tokio::test]
async fn rollback_for_known_device() {
    let scene = Scene::new().await;
    let stored = scene.owner.stored().await.unwrap();
    let fork = scene.fork_at(2);
    scene
        .emulator
        .change(fork, |view| view.tamper(|log| log["proof"] = Value::Null));

    let owner = scene.owner.restart(&scene.emulator);
    owner.connection.show(fork);
    let mismatch = (1, VerifyErrorReason::PinMismatch);
    assert_eq!(verify_error(owner.pull().await), mismatch);
    assert_eq!(
        verify_error(owner.append(message(PUBLIC, 3)).await),
        mismatch
    );

    scene.emulator.change(fork, |view| view.logs.clear());
    let hidden = (0, VerifyErrorReason::PinMismatch);
    assert_eq!(verify_error(owner.pull().await), hidden);
    assert_eq!(owner.stored().await.unwrap(), stored);
}

/// A new device has seen nothing. The central log shows that links are missing.
#[tokio::test]
async fn rollback_for_new_device() {
    let scene = Scene::new().await;

    for length in 0..LENGTH {
        let fork = scene.fork_at(usize::try_from(length).unwrap());
        let hidden = SessionError::CentralLog(CentralLogError::HiddenLink(length));
        let device = scene.device(fork);
        assert_eq!(refusal(device.pull().await), hidden);
        assert_eq!(device.stored().await.unwrap(), None);

        // The device does not extend what it is shown.
        let device = scene.device(fork);
        let result = match length {
            0 => device.create().await,
            _ => device.append(message(PUBLIC, 3)).await,
        };
        assert_eq!(refusal(result), hidden);

        // Without a proof there is only a warning.
        scene
            .emulator
            .change(fork, |view| view.tamper(|log| log["proof"] = Value::Null));
        let result = scene.device(fork).pull().await;
        assert_eq!(unproven(result), UnprovenReason::Missing);
    }
}

/// Two devices of a user are shown different links at one position.
#[tokio::test]
async fn split_view() {
    let scene = Scene::new().await;
    let fork = scene.emulator.fork();
    let victim = scene.device(fork);
    scene.owner.append(message(PUBLIC, 3)).await.unwrap();
    victim.append(message(PUBLIC, 4)).await.unwrap();

    // The honest auditors do not sign a second version of an epoch.
    scene.emulator.next_epoch().await;
    let progress = scene.emulator.publish(fork).await;
    assert_eq!(progress, Progress::Waiting(2));
    assert_eq!(proven(scene.owner.pull().await), LENGTH + 1);
    assert_eq!(proven(victim.pull().await), LENGTH);

    let forked = SessionError::CentralLog(CentralLogError::ForkedLink(LENGTH));
    scene.emulator.copy_central_log(fork);
    assert_eq!(refusal(victim.pull().await), forked);
    assert_eq!(refusal(scene.device(fork).pull().await), forked);

    // The victim keeps the link it has seen.
    victim.connection.show(HONEST_VIEW);
    let mismatch = (LENGTH, VerifyErrorReason::PinMismatch);
    assert_eq!(verify_error(victim.pull().await), mismatch);
}

/// The log of another actor is served.
#[tokio::test]
async fn log_of_another_actor() {
    let scene = Scene::new().await;
    let fork = scene.emulator.fork();
    let other = Device::new(&scene.emulator, user(2), &account_keys());
    scene.emulator.change(fork, |view| {
        let log = view.logs[&user(1)].clone();
        view.logs.insert(user(2), log);
    });

    other.connection.show(fork);
    let wrong = (0, VerifyErrorReason::WrongActor);
    assert_eq!(verify_error(other.pull().await), wrong);
}

#[tokio::test]
async fn tampered_logs() {
    type Change = fn(&mut Value);

    fn remove(value: &mut Value, field: &str) {
        value.as_object_mut().unwrap().remove(field).unwrap();
    }

    fn links(log: &mut Value) -> &mut Vec<Value> {
        log["links"].as_array_mut().unwrap()
    }

    let scene = Scene::new().await;
    let full: [(Change, u64, VerifyErrorReason); 7] = [
        (
            |log| remove(&mut log["links"][1], "signature"),
            1,
            VerifyErrorReason::MissingSignature,
        ),
        (
            |log| remove(&mut log["links"][1], "inner"),
            1,
            VerifyErrorReason::MissingInner,
        ),
        (
            |log| log["links"][1]["inner"] = log["links"][2]["inner"].clone(),
            1,
            VerifyErrorReason::InnerMismatch,
        ),
        (
            |log| log["links"][2]["signature"] = log["links"][1]["signature"].clone(),
            2,
            VerifyErrorReason::InvalidSignature,
        ),
        (
            |log| {
                links(log).remove(1);
            },
            1,
            VerifyErrorReason::SequenceGap,
        ),
        (
            |log| links(log).swap(1, 2),
            1,
            VerifyErrorReason::SequenceGap,
        ),
        (
            |log| log["verifyingKeys"] = Value::Array(Vec::new()),
            0,
            VerifyErrorReason::UnknownKey,
        ),
    ];
    let sparsely: [(Change, u64, VerifyErrorReason); 2] = [
        (
            |log| remove(&mut log["links"][2], "signature"),
            2,
            VerifyErrorReason::MissingSignature,
        ),
        (
            |log| remove(&mut log["links"][0], "inner"),
            0,
            VerifyErrorReason::MissingInner,
        ),
    ];

    let full = full.map(|case| (Replay::Full, case));
    let sparsely = sparsely.map(|case| (sparse(&[]), case));
    for (position, (replay, case)) in full.into_iter().chain(sparsely).enumerate() {
        let (change, sequence, reason) = case;
        let fork = scene.emulator.fork();
        scene.emulator.change(fork, |view| view.tamper(change));

        let device = scene.device(fork);
        let result = device.pull_with(replay.clone()).await;
        assert_eq!(
            verify_error(result),
            (sequence, reason),
            "change {position}"
        );
        assert_eq!(device.stored().await.unwrap(), None);

        device.connection.show(HONEST_VIEW);
        assert_eq!(proven(device.pull_with(replay).await), LENGTH);
    }
}

/// A server that drops the revocation of a key is noticed.
#[tokio::test]
async fn hidden_revocation() {
    let scene = Scene::new().await;
    scene.owner.add_key().await.unwrap();
    let fork = scene.emulator.fork();
    let known = scene.device(fork);
    known.pull().await.unwrap();
    scene.owner.revoke_key().await.unwrap();
    scene.emulator.next_epoch().await;

    // The old epoch is not outdated yet.
    assert_eq!(proven(known.pull().await), LENGTH);
    scene.emulator.copy_central_log(fork);
    let hidden = SessionError::CentralLog(CentralLogError::HiddenLink(LENGTH + 1));
    assert_eq!(refusal(known.pull().await), hidden);

    known.connection.show(HONEST_VIEW);
    let log = known.pull().await.unwrap().log.unwrap();
    assert!(log.keys()[0].revoked.is_some());
    assert_eq!(messages(&log).len(), 2);
}
