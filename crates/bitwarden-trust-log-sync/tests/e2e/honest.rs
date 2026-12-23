//! The server is honest and available.

use std::sync::Arc;

use bitwarden_trust_log::{
    ActorId, ActorKind, AppendError, Message, Replay, VerifyErrorReason, Visibility,
    sync::{Assurance, Outbox, SessionError, SyncError},
};
use tokio::sync::Barrier;
use uuid::Uuid;

use crate::{
    device::{Device, messages, refusal, sparse},
    emulator::{Emulator, Endpoint},
    keys::{FIRST_KEY, SECOND_KEY, account_keys},
    messages::{PRIVATE, PRIVILEGED, PUBLIC, message},
};

const CONFLICT: u16 = 409;
const NO_CONTENT: u16 = 204;

pub fn user(id: u128) -> ActorId {
    ActorId {
        kind: ActorKind::User,
        id: Uuid::from_u128(id),
    }
}

#[tokio::test]
async fn create_append_and_pull() {
    let emulator = Emulator::start().await;
    let device = Device::new(&emulator, user(1), &account_keys());
    assert_eq!(device.pull().await.unwrap().log, None);
    assert_eq!(
        refusal(device.append(message(PUBLIC, 1)).await),
        SessionError::LogMissing
    );

    device.create().await.unwrap();
    device.append(message(PUBLIC, 1)).await.unwrap();
    let appended = device.append(message(PRIVATE, 2)).await.unwrap().log;
    assert_eq!(emulator.count(user(1)), 3);
    assert_eq!(refusal(device.create().await), SessionError::LogExists);

    let synced = device.pull().await.unwrap();
    let log = synced.log.unwrap();
    assert_eq!(synced.outbox, Outbox::Empty);
    assert_eq!(log.head(), appended.head());
    assert_eq!(messages(&log), [message(PUBLIC, 1), message(PRIVATE, 2)]);
    assert_eq!(device.stored().await.unwrap(), Some(log));
}

/// Actors of different kinds can have the same id.
#[tokio::test]
async fn kinds_of_actors() {
    let emulator = Emulator::start().await;
    let kinds = [
        ActorKind::User,
        ActorKind::Organization,
        ActorKind::Provider,
    ];
    let actors = kinds.map(|kind| ActorId { kind, ..user(1) });

    for (links, actor) in (1..).zip(actors) {
        let device = Device::new(&emulator, actor, &account_keys());
        device.create().await.unwrap();
        for content in 1..links {
            device.append(message(PUBLIC, content)).await.unwrap();
        }
    }
    emulator.next_epoch().await;

    assert_eq!(actors.map(|actor| emulator.count(actor)), [1, 2, 3]);
    for (links, actor) in (1..).zip(actors) {
        let reader = Device::new(&emulator, user(2), &account_keys());
        let synced = reader.read(actor, Replay::Full, Visibility::Public).await;
        let assurance = synced.unwrap().assurance;
        assert!(matches!(assurance, Assurance::Proven { links: proven, .. } if proven == links));
    }
}

#[tokio::test]
async fn two_devices_of_one_user() {
    let emulator = Emulator::start().await;
    let keys = account_keys();
    let first = Device::new(&emulator, user(1), &keys);
    let second = Device::new(&emulator, user(1), &keys);

    first.create().await.unwrap();
    second.append(message(PRIVATE, 1)).await.unwrap();
    first.append(message(PRIVATE, 2)).await.unwrap();

    let expected = [message(PRIVATE, 1), message(PRIVATE, 2)];
    let logs = [first.pull().await, second.pull().await].map(|synced| synced.unwrap().log.unwrap());
    assert_eq!(messages(&logs[0]), expected);
    assert_eq!(logs[0], logs[1]);
}

#[tokio::test]
async fn reader_of_another_log() {
    let emulator = Emulator::start().await;
    let owner = Device::new(&emulator, user(1), &account_keys());
    owner.create().await.unwrap();
    owner.append(message(PRIVATE, 1)).await.unwrap();
    owner.append(message(PRIVILEGED, 2)).await.unwrap();
    owner.append(message(PUBLIC, 3)).await.unwrap();
    owner.append(message(PRIVATE, 4)).await.unwrap();

    let reader = Device::new(&emulator, user(2), &account_keys());
    for replay in [Replay::Full, sparse(&[PUBLIC, PRIVATE])] {
        let read = reader.read(user(1), replay, Visibility::Public).await;
        let log = read.unwrap().log.unwrap();
        assert_eq!(messages(&log), [message(PUBLIC, 3)]);
        assert_eq!(log.head(), owner.stored().await.unwrap().unwrap().head());
    }

    // The reader expects messages the server does not give it.
    let read = reader
        .read(user(1), Replay::Full, Visibility::Private)
        .await;
    let SessionError::Verify(error) = refusal(read) else {
        panic!("Not a verification error");
    };
    assert_eq!(error.reason, VerifyErrorReason::MissingInner);
    assert_eq!(error.sequence, 1);
}

/// A user cannot start the log of someone else.
#[tokio::test]
async fn append_to_another_log() {
    let emulator = Emulator::start().await;
    let device = Device::new(&emulator, user(2), &account_keys());
    assert_eq!(
        refusal(device.create_for(user(1)).await),
        SessionError::Rejected
    );
    assert_eq!(emulator.count(user(1)), 0);
}

#[tokio::test]
async fn full_and_sparse_replay() {
    let emulator = Emulator::start().await;
    let keys = account_keys();
    let owner = Device::new(&emulator, user(1), &keys);
    owner.create().await.unwrap();
    owner.append(message(PUBLIC, 1)).await.unwrap();
    owner.append(message(PRIVATE, 2)).await.unwrap();
    owner.add_key().await.unwrap();
    owner.append(message(PUBLIC, 3)).await.unwrap();
    owner.append(message(PRIVATE, 4)).await.unwrap();

    let device = Device::new(&emulator, user(1), &keys);
    let head = owner.stored().await.unwrap().unwrap().head();
    let cases = [
        (Replay::Full, vec![0, 1, 2, 3, 4, 5]),
        (sparse(&[]), vec![0, 3]),
        (sparse(&[PUBLIC]), vec![0, 1, 3, 4]),
        (sparse(&[PRIVATE]), vec![0, 2, 3, 5]),
        (sparse(&[PUBLIC, PRIVATE]), vec![0, 1, 2, 3, 4, 5]),
    ];
    for (replay, expected) in cases {
        let log = device.pull_with(replay).await.unwrap().log.unwrap();
        let replayed: Vec<u64> = log.messages().iter().map(|(at, _)| *at).collect();
        assert_eq!(replayed, expected);
        assert_eq!((log.head(), log.keys().len()), (head, 2));
        assert_eq!(device.stored().await.unwrap(), Some(log));
    }
}

#[tokio::test]
async fn key_rotation() {
    let emulator = Emulator::start().await;
    let keys = account_keys();
    let device = Device::new(&emulator, user(1), &keys);
    device.create().await.unwrap();
    device.append(message(PUBLIC, 1)).await.unwrap();
    device.add_key().await.unwrap();
    device.revoke_key().await.unwrap();
    device
        .append_as(message(PUBLIC, 2), SECOND_KEY)
        .await
        .unwrap();

    // Another device needs the revoked key to verify the first links.
    let other = Device::new(&emulator, user(1), &keys);
    for replay in [Replay::Full, sparse(&[])] {
        let log = other.pull_with(replay).await.unwrap().log.unwrap();
        let revoked = log.keys().iter().map(|key| key.revoked.map(|(at, _)| at));
        assert_eq!(revoked.collect::<Vec<_>>(), [Some(3), None]);
    }

    let refused = other.append_as(message(PUBLIC, 3), FIRST_KEY).await;
    assert!(matches!(
        refused,
        Err(SyncError::Append(AppendError::SignerNotValid))
    ));
    assert_eq!(emulator.count(user(1)), 5);
}

/// Both devices sign a link for the same position.
#[tokio::test]
async fn conflicting_appends() {
    let emulator = Emulator::start().await;
    let keys = account_keys();
    let devices = [(); 2].map(|_| Device::new(&emulator, user(1), &keys));
    devices[0].create().await.unwrap();
    devices[0].connection.take_statuses(Endpoint::Upload);

    let barrier = Arc::new(Barrier::new(devices.len()));
    devices.iter().for_each(|device| device.wait_at(&barrier));
    let results = tokio::join!(
        devices[0].append(message(PUBLIC, 0)),
        devices[1].append(message(PUBLIC, 1)),
    );
    let winner = usize::from(results.0.is_err());
    let loser = 1 - winner;
    let refused = [results.0, results.1].into_iter().nth(loser).unwrap();
    assert_eq!(refusal(refused), SessionError::Conflict);

    let statuses = |device: usize| {
        let connection = &devices[device].connection;
        connection.take_statuses(Endpoint::Upload)
    };
    assert_eq!(statuses(winner), [NO_CONTENT]);
    assert_eq!(statuses(loser), [CONFLICT]);

    // The message fits on the log after the other one.
    let content = |device: usize| message(PUBLIC, u8::try_from(device).unwrap());
    devices[loser].append(content(loser)).await.unwrap();
    let log = devices[winner].pull().await.unwrap().log.unwrap();
    assert_eq!(messages(&log), [content(winner), content(loser)]);
}

/// The outer links are the same, so the log holds the message once.
#[tokio::test]
async fn identical_appends() {
    let emulator = Emulator::start().await;
    let keys = account_keys();
    let devices = [(); 2].map(|_| Device::new(&emulator, user(1), &keys));
    devices[0].create().await.unwrap();

    let barrier = Arc::new(Barrier::new(devices.len()));
    devices.iter().for_each(|device| device.wait_at(&barrier));
    let results = tokio::join!(
        devices[0].append(message(PUBLIC, 1)),
        devices[1].append(message(PUBLIC, 1)),
    );
    assert_eq!(results.0.unwrap().log.head(), results.1.unwrap().log.head());
    assert_eq!(emulator.count(user(1)), 2);
}

#[tokio::test]
async fn many_concurrent_appends() {
    const MESSAGES: u8 = 5;

    let emulator = Emulator::start().await;
    let keys = account_keys();
    let devices = [(); 3].map(|_| Device::new(&emulator, user(1), &keys));
    devices[0].create().await.unwrap();

    let write = async |device: usize| {
        for content in 0..MESSAGES {
            let content = u8::try_from(device).unwrap() * MESSAGES + content;
            append_until_stored(&devices[device], message(PUBLIC, content)).await;
        }
    };
    tokio::join!(write(0), write(1), write(2));

    let log = devices[0].pull().await.unwrap().log.unwrap();
    let mut contents: Vec<_> = messages(&log).into_iter().map(content).collect();
    contents.sort_unstable();
    assert_eq!(contents, (0..3 * MESSAGES).collect::<Vec<_>>());
}

async fn append_until_stored(device: &Device, message: Message) {
    loop {
        match device.append(message.clone()).await {
            Ok(_) => return,
            Err(error) => assert_eq!(refusal::<()>(Err(error)), SessionError::Conflict),
        }
    }
}

fn content(message: Message) -> u8 {
    match message {
        Message::Application { body, .. } => body[0],
        other => panic!("Unexpected message {other:?}"),
    }
}
