//! Requests fail, but the server is honest.

use bitwarden_trust_log::{
    Message,
    sync::{Outbox, SessionError, SyncError},
};
use reqwest::StatusCode;

use crate::{
    device::{Device, messages, refusal, sparse},
    emulator::{Emulator, Endpoint, Fault, MAX_UPLOAD},
    honest::user,
    keys::account_keys,
    messages::{PUBLIC, message},
};

const NO_CONTENT: u16 = 204;
const PAYLOAD_TOO_LARGE: u16 = 413;
const UNAVAILABLE: Fault = Fault::NotProcessed(StatusCode::SERVICE_UNAVAILABLE);

/// The link was stored, but the device does not know.
#[tokio::test]
async fn lost_answer() {
    for fault in [Fault::LostAnswer, Fault::BadGateway] {
        let emulator = Emulator::start().await;
        let device = Device::new(&emulator, user(1), &account_keys());
        device.create().await.unwrap();
        device.connection.take_statuses(Endpoint::Upload);

        device.connection.fail_next(Endpoint::Upload, fault);
        let update = message(PUBLIC, 1);
        assert_eq!(
            refusal(device.append(update.clone()).await),
            SessionError::Unconfirmed
        );
        assert_eq!(emulator.count(user(1)), 2);
        assert_eq!(
            refusal(device.append(update.clone()).await),
            SessionError::Unsettled
        );

        let synced = device.pull().await.unwrap();
        assert_eq!(synced.outbox, Outbox::Published(update.clone()));
        assert_eq!(messages(&synced.log.unwrap()), [update]);
        let statuses = device.connection.take_statuses(Endpoint::Upload);
        assert_eq!(statuses, [NO_CONTENT], "The link is sent once");
        assert_eq!(device.pull().await.unwrap().outbox, Outbox::Empty);
    }
}

/// The device does not see the stored link, and sends it again.
#[tokio::test]
async fn resend_after_lost_answer() {
    let emulator = Emulator::start().await;
    let device = Device::new(&emulator, user(1), &account_keys());
    device.create().await.unwrap();
    device.connection.take_statuses(Endpoint::Upload);

    let (connection, update) = (&device.connection, message(PUBLIC, 1));
    connection.fail_next(Endpoint::Upload, Fault::LostAnswer);
    let result = device.append(update.clone()).await;
    assert_eq!(refusal(result), SessionError::Unconfirmed);

    connection.fail_next(Endpoint::Fetch, Fault::StaleLog(1));
    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Published(update.clone()));
    assert_eq!(messages(&synced.log.unwrap()), [update]);

    let statuses = connection.take_statuses(Endpoint::Upload);
    assert_eq!(statuses, [NO_CONTENT, NO_CONTENT]);
    assert_eq!(emulator.count(user(1)), 2);
}

/// Another device appended after the link whose answer was lost, or instead of a link that did not
/// arrive.
#[tokio::test]
async fn append_of_another_device_before_recovery() {
    for (fault, is_stored) in [(Fault::LostAnswer, true), (UNAVAILABLE, false)] {
        let emulator = Emulator::start().await;
        let keys = account_keys();
        let device = Device::new(&emulator, user(1), &keys);
        let other = Device::new(&emulator, user(1), &keys);
        device.create().await.unwrap();

        let (first, second) = (message(PUBLIC, 1), message(PUBLIC, 2));
        device.connection.fail_next(Endpoint::Upload, fault);
        let result = device.append(first.clone()).await;
        assert_eq!(refusal(result), SessionError::Unconfirmed);
        other.append(second.clone()).await.unwrap();

        let synced = device.pull().await.unwrap();
        let log = messages(&synced.log.unwrap());
        if is_stored {
            assert_eq!(synced.outbox, Outbox::Published(first.clone()));
            assert_eq!(log, [first, second]);
        } else {
            assert_eq!(synced.outbox, Outbox::Dropped(first));
            assert_eq!(log, [second]);
        }
    }
}

#[tokio::test]
async fn unavailable_server() {
    let emulator = Emulator::start().await;
    let device = Device::new(&emulator, user(1), &account_keys());
    let connection = &device.connection;

    connection.fail_next(Endpoint::Upload, UNAVAILABLE);
    let created = device.create().await;
    assert_eq!(refusal(created), SessionError::Unconfirmed);
    assert_eq!(emulator.count(user(1)), 0);

    // The pull tries again, and fails again.
    connection.fail_next(Endpoint::Upload, UNAVAILABLE);
    let synced = device.pull().await.unwrap();
    assert!(matches!(synced.outbox, Outbox::Pending(Message::AddKey(_))));
    assert_eq!(synced.log, None);

    let synced = device.pull().await.unwrap();
    assert!(matches!(
        synced.outbox,
        Outbox::Published(Message::AddKey(_))
    ));
    assert_eq!(emulator.count(user(1)), 1);

    let stored = device.stored().await.unwrap();
    assert_eq!(stored, synced.log);
    for fault in [
        UNAVAILABLE,
        Fault::BadGateway,
        Fault::LostAnswer,
        Fault::NotProcessed(StatusCode::UNAUTHORIZED),
    ] {
        connection.fail_next(Endpoint::Fetch, fault);
        assert!(matches!(device.pull().await, Err(SyncError::Remote(_))));
        connection.fail_next(Endpoint::Fetch, fault);
        let result = device.append(message(PUBLIC, 1)).await;
        assert!(matches!(result, Err(SyncError::Remote(_))));
        assert_eq!(device.stored().await.unwrap(), stored);
    }

    device.append(message(PUBLIC, 1)).await.unwrap();
    assert_eq!(emulator.count(user(1)), 2);
}

#[tokio::test]
async fn refused_link() {
    let emulator = Emulator::start().await;
    let device = Device::new(&emulator, user(1), &account_keys());
    device.create().await.unwrap();
    device.connection.take_statuses(Endpoint::Upload);

    let large = Message::Application {
        message_type: PUBLIC,
        body: vec![0; MAX_UPLOAD],
    };
    assert_eq!(refusal(device.append(large).await), SessionError::Rejected);
    let statuses = device.connection.take_statuses(Endpoint::Upload);
    assert_eq!(statuses, [PAYLOAD_TOO_LARGE]);

    device.append(message(PUBLIC, 1)).await.unwrap();
    let log = device.pull().await.unwrap().log.unwrap();
    assert_eq!(messages(&log), [message(PUBLIC, 1)]);
}

#[tokio::test]
async fn restart() {
    let emulator = Emulator::start().await;
    let device = Device::new(&emulator, user(1), &account_keys());
    device.create().await.unwrap();
    device.append(message(PUBLIC, 1)).await.unwrap();
    emulator.next_epoch().await;
    let log = device.pull_with(sparse(&[PUBLIC])).await.unwrap().log;

    let device = device.restart(&emulator);
    device.connection.take_statuses(Endpoint::Fetch);
    assert_eq!(device.stored().await.unwrap(), log);
    let requests = device.connection.take_statuses(Endpoint::Fetch);
    assert!(requests.is_empty(), "The stored log is read offline");

    device.connection.fail_next(Endpoint::Upload, UNAVAILABLE);
    let update = message(PUBLIC, 2);
    let result = device.append(update.clone()).await;
    assert_eq!(refusal(result), SessionError::Unconfirmed);

    let device = device.restart(&emulator);
    let result = device.append(message(PUBLIC, 3)).await;
    assert_eq!(refusal(result), SessionError::Unsettled);
    let synced = device.pull().await.unwrap();
    assert_eq!(synced.outbox, Outbox::Published(update.clone()));
    assert_eq!(messages(&synced.log.unwrap()), [message(PUBLIC, 1), update]);
}
