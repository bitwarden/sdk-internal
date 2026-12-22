//! What a replay logs.

use std::{cell::RefCell, collections::BTreeSet, io::Write, sync::Once};

use bitwarden_crypto::{KeyStore, SignatureAlgorithm, SigningKey};
use bitwarden_trust_log::{AddKeyBody, KeyScope, Message, Pin, Visibility};
use tracing::Level;
use tracing_subscriber::{
    Layer, filter::dynamic_filter_fn, layer::SubscriberExt, util::SubscriberInitExt,
};

use crate::{
    common::SimIds,
    server::Request,
    world::{PRIVATE_NOTE, SET_FLAG, World, revoke},
};

thread_local! {
    /// What the current thread logged. `None` if it is not captured.
    static OUTPUT: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

struct Output;

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        OUTPUT.with_borrow_mut(|output| output.as_mut().unwrap().extend(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Installs one subscriber for all tests. Subscribers of single threads can miss events while other
/// tests run.
/// Ref: <https://github.com/tokio-rs/tracing/issues/2874>
fn install_subscriber() {
    static INSTALLED: Once = Once::new();

    INSTALLED.call_once(|| {
        let is_captured = dynamic_filter_fn(|_, _| OUTPUT.with_borrow(Option::is_some));
        let layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .without_time()
            .with_writer(|| Output)
            .with_filter(is_captured);
        tracing_subscriber::registry().with(layer).init();
    });
}

/// Returns the lines logged by `run` at `level` and above.
fn logged(level: Level, run: impl FnOnce()) -> Vec<String> {
    install_subscriber();
    OUTPUT.set(Some(Vec::new()));
    run();

    let text = String::from_utf8(OUTPUT.take().unwrap()).unwrap();
    text.lines()
        .filter(|line| {
            let logged: Level = line.split_whitespace().next().unwrap().parse().unwrap();
            logged <= level
        })
        .map(str::to_owned)
        .collect()
}

/// Appends a private note, a second key, and the revocation of the first key.
fn world(store: &KeyStore<SimIds>) -> World<'_> {
    let mut world = World::new(store, 0);
    let first = world.keys[0].slot;
    let note = Message::Application {
        message_type: PRIVATE_NOTE,
        body: vec![222, 173, 190, 239],
    };
    world.append(0, note, first).unwrap();

    let key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let public_key = key.to_verifying_key();
    let body = AddKeyBody::signature_key(&public_key, KeyScope::Default).unwrap();
    let second = world.ctx.add_local_signing_key(key);
    world.append(0, Message::AddKey(body), first).unwrap();
    world.server.keys.push(public_key);

    let revocation = revoke(world.keys[0].id.clone());
    world.append(0, revocation, second).unwrap();
    world
}

fn assert_contains(line: &str, parts: &[&str]) {
    for part in parts {
        assert!(line.contains(part), "{part:?} is missing in {line}");
    }
}

#[test]
fn full_replay_logs_every_event() {
    let store = KeyStore::default();
    let world = world(&store);
    let lines = logged(Level::DEBUG, || {
        world
            .verify(&Request::Full, Visibility::Private, None)
            .unwrap();
    });
    let log = world
        .verify(&Request::Full, Visibility::Private, None)
        .unwrap();
    let [first, second] = [0, 1].map(|index| format!("{:?}", log.keys()[index].key_id));

    assert_eq!(lines.len(), 6);
    assert_contains(
        &lines[0],
        &["Replaying trust log", "links=4", "replay=Full"],
    );
    assert_contains(
        &lines[1],
        &["sequence=0", "2023-11-14T22:13:20Z", "event=AddKey", &first],
    );
    assert_contains(
        &lines[2],
        &["sequence=1", "MessageType(1002)", "body_length: 4", &first],
    );
    assert_contains(&lines[3], &["sequence=2", "AddKey", &first, &second]);
    assert_contains(
        &lines[4],
        &["sequence=3", "RevokeKey", "Rotation", &first, &second],
    );
    assert_contains(&lines[5], &["Verified trust log", "sequence=3"]);
}

/// Bodies can be private, and are not logged in any format.
#[test]
fn bodies_are_not_logged() {
    let store = KeyStore::default();
    let world = world(&store);
    let lines = logged(Level::TRACE, || {
        world
            .verify(&Request::Full, Visibility::Private, None)
            .unwrap();
    })
    .join("\n");
    assert!(!lines.contains("222, 173"));
    assert!(!lines.to_lowercase().contains("deadbeef"));
}

#[test]
fn sparse_replay_traces_skips() {
    let store = KeyStore::default();
    let world = world(&store);
    let request = Request::Sparse(BTreeSet::from([SET_FLAG]));
    let run = || {
        world.verify(&request, Visibility::Private, None).unwrap();
    };

    let lines = logged(Level::DEBUG, run);
    assert_eq!(lines.len(), 5);
    assert!(!lines.join("\n").contains("MessageType(1002)"));

    let lines = logged(Level::TRACE, run);
    assert_eq!(lines.len(), 6);
    assert_contains(
        &lines[2],
        &["Skipped link", "sequence=1", "MessageType(1002)"],
    );
}

#[test]
fn withheld_message_is_logged() {
    let store = KeyStore::default();
    let world = world(&store);
    let lines = logged(Level::DEBUG, || {
        world
            .verify(&Request::Full, Visibility::Public, None)
            .unwrap();
    });
    assert_contains(
        &lines[2],
        &["withheld", "sequence=1", "MessageType(1002)", "Private"],
    );
}

#[test]
fn rejection_is_logged() {
    let store = KeyStore::default();
    let world = world(&store);
    let mut links = world.server.serve(&Request::Full, Visibility::Private);
    links[2].signature = None;
    let lines = logged(Level::DEBUG, || {
        world
            .verify_links(&links, &Request::Full, Visibility::Private, None)
            .unwrap_err();
    });
    assert_eq!(lines.len(), 4);
    assert_contains(
        &lines[3],
        &["Rejected trust log", "sequence=2", "MissingSignature"],
    );

    // A log that ends before the pin.
    let head = world.verify(&Request::Full, Visibility::Private, None);
    let pin = Pin {
        sequence: 9,
        ..head.unwrap().head()
    };
    let lines = logged(Level::DEBUG, || {
        world
            .verify(&Request::Full, Visibility::Private, Some(pin))
            .unwrap_err();
    });
    assert_contains(
        lines.last().unwrap(),
        &["Rejected trust log", "PinMismatch"],
    );
}
