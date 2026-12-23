//! What the first read of an actor's own log must show.

use bitwarden_trust_log::protocol::log::{
    AddKeyBody, Anchor, KeyScope, Message, Pin, Replay, VerifyErrorReason, Visibility,
};

use crate::{
    common::{
        EncodedLink, TrustLog, Verifier,
        suite::{TestKey, TestSuite},
    },
    honest::all_requests,
    server::{Request, serve},
    world::{SET_FLAG, World, now, revoke},
};

const OWNER: Visibility = Visibility::Private;

/// Reads `links` as the owner of `keys`. Returns the head or why the log is refused.
fn read(
    world: &World,
    links: &[EncodedLink],
    request: &Request,
    keys: &[TestKey],
    pin: Option<Pin>,
) -> Result<Pin, VerifyErrorReason> {
    let replay = match request {
        Request::Full => Replay::Full,
        Request::Sparse(types) => Replay::Sparse {
            types: types.clone(),
        },
    };

    Verifier {
        actor: world.actor,
        registry: &world.registry,
        keys: &world.server.keys,
        entitlement: OWNER,
        pin,
        anchor: Anchor::SignedBy(keys.iter().map(TestKey::thumbprint).collect()),
    }
    .verify(&serve(links, request, OWNER), replay)
    .map(|log| log.head())
    .map_err(|error| error.reason)
}

fn addition(key: TestKey) -> Message {
    let key = key.to_verifying_key();
    Message::AddKey(AddKeyBody::signature_key::<TestSuite>(&key, KeyScope::Default).unwrap())
}

/// Adds a key signed by the first key, and returns it.
fn add_key(world: &mut World) -> TestKey {
    let key = world.new_key();
    let first = world.keys[0].key;
    world.append(0, addition(key), first).unwrap();
    world.server.keys.push(key.to_verifying_key());
    key
}

fn flag() -> Message {
    Message::Application {
        message_type: SET_FLAG,
        body: vec![],
    }
}

#[test]
fn first_key_anchors_every_log() {
    for seed in 0..4 {
        let mut world = World::with_history(seed, 16);
        let first = world.keys[0].key;
        let other = world.new_key();

        for request in all_requests() {
            let links = &world.server.links;
            assert!(read(&world, links, &request, &[first], None).is_ok());
            assert!(read(&world, links, &request, &[other, first], None).is_ok());
            for keys in [&[other][..], &[]] {
                let result = read(&world, links, &request, keys, None);
                assert_eq!(result, Err(VerifyErrorReason::NotAnchored));
            }
        }
    }
}

/// The server starts a log with its own key, and adds the public key of the account.
#[test]
fn listed_key_is_not_enough() {
    let mut world = World::new(0);
    let own = world.keys[0].key;
    let attacker = world.new_key();
    world.server.keys.push(attacker.to_verifying_key());

    let (mut fake, genesis) = TrustLog::create(world.actor, &attacker, now()).unwrap();
    let mut append = |message| {
        fake.append(message, &attacker, now(), &world.registry)
            .unwrap()
    };
    let links = [genesis, append(addition(own)), append(flag())];

    for request in all_requests() {
        let result = read(&world, &links, &request, &[own], None);
        assert_eq!(result, Err(VerifyErrorReason::NotAnchored));
    }
}

/// After a rotation, the new key does not accept the log from before its first signature.
#[test]
fn rotated_key_refuses_old_log() {
    let mut world = World::new(0);
    let key = add_key(&mut world);
    let old = world.server.links.clone();
    let revocation = revoke(world.keys[0].id);
    world.append(0, revocation, key).unwrap();
    world.append(0, flag(), key).unwrap();

    for request in all_requests() {
        let result = read(&world, &old, &request, &[key], None);
        assert_eq!(result, Err(VerifyErrorReason::NotAnchored));
        assert!(read(&world, &world.server.links, &request, &[key], None).is_ok());
    }
}

/// Sparse replay does not verify the only link the key signed, unless it is the last one.
#[test]
fn skipped_signature_is_no_anchor() {
    let mut world = World::new(0);
    let key = add_key(&mut world);
    let first = world.keys[0].key;
    let sparse = Request::Sparse(Default::default());

    world.append(0, flag(), key).unwrap();
    assert!(read(&world, &world.server.links, &sparse, &[key], None).is_ok());

    world.append(0, flag(), first).unwrap();
    let result = read(&world, &world.server.links, &sparse, &[key], None);
    assert_eq!(result, Err(VerifyErrorReason::NotAnchored));
    for request in [Request::Full, Request::Sparse([SET_FLAG].into())] {
        assert!(read(&world, &world.server.links, &request, &[key], None).is_ok());
    }
}

/// A pinned device knows its log, also with a key that has not signed yet.
#[test]
fn pin_replaces_the_anchor() {
    let mut world = World::new(0);
    let first = world.keys[0].key;
    let links = world.server.links.clone();
    let pin = read(&world, &links, &Request::Full, &[first], None).unwrap();
    let key = add_key(&mut world);

    for request in all_requests() {
        let result = read(&world, &world.server.links, &request, &[key], None);
        assert_eq!(result, Err(VerifyErrorReason::NotAnchored));
        assert!(read(&world, &world.server.links, &request, &[key], Some(pin)).is_ok());
    }
}
