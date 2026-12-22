//! Attacks the protocol does not prevent. Each scenario asserts that the attack succeeds, so a
//! protocol change that prevents it fails the scenario.

use bitwarden_crypto::{KeyStore, SignatureAlgorithm, SigningKey};
use bitwarden_trust_log::{
    AddKeyBody, EncodedLink, KeyScope, KeyType, Message, Registry, TrustLog, VerifyErrorReason,
    Visibility,
};

use crate::{
    server::Request,
    wire::{self, Outer},
    world::{ADD_MEMBER, SET_FLAG, World, now, revoke},
};

const HISTORY_LENGTH: usize = 12;
const OWNER: Visibility = Visibility::Private;

fn flag(body: u8) -> Message {
    Message::Application {
        message_type: SET_FLAG,
        body: vec![body],
    }
}

fn signature_key_body(key: &SigningKey) -> AddKeyBody {
    AddKeyBody::signature_key(&key.to_verifying_key(), KeyScope::Default).unwrap()
}

/// Without a pin, nothing connects the genesis key to the actor. The server invents a whole log.
#[test]
fn fabricated_log_passes() {
    let store = KeyStore::default();
    let mut world = World::with_history(&store, 0, HISTORY_LENGTH);
    let honest_head = world.verify(&Request::Full, OWNER, None).unwrap().head();

    let attacker = world.ctx.make_signing_key(SignatureAlgorithm::MlDsa44);
    let (fabricated, genesis) = TrustLog::create(world.actor, attacker, now(), &world.ctx).unwrap();
    world
        .server
        .keys
        .push(world.ctx.get_verifying_key(attacker).unwrap());

    let read = world
        .verify_links(std::slice::from_ref(&genesis), &Request::Full, OWNER, None)
        .unwrap();
    assert_eq!(read, fabricated);

    let error = world
        .verify_links(&[genesis], &Request::Full, OWNER, Some(honest_head))
        .unwrap_err();
    assert_eq!(error.reason, VerifyErrorReason::PinMismatch);
}

/// Two devices that append at the same position both produce a validly signed link. The server
/// keeps both, and a fork needs no stolen key.
#[test]
fn concurrent_appends_fork() {
    let store = KeyStore::default();
    let world = World::with_history(&store, 1, HISTORY_LENGTH);
    let signer = world.valid_signers()[0].slot;
    let synced = world.verify(&Request::Full, OWNER, None).unwrap();

    let fork = |body: u8| {
        let mut device = synced.clone();
        let link = device
            .append(flag(body), signer, now(), &world.registry, &world.ctx)
            .unwrap();
        let links: Vec<EncodedLink> = [world.server.links.clone(), vec![link]].concat();
        (device, links)
    };
    let (first, first_links) = fork(1);
    let (second, second_links) = fork(2);
    assert_ne!(first.head().hash, second.head().hash);

    // Both forks verify, for a new reader and for a reader pinned before the fork.
    for links in [&first_links, &second_links] {
        for pin in [None, Some(synced.head())] {
            world
                .verify_links(links, &Request::Full, OWNER, pin)
                .unwrap();
        }
    }

    // The device whose upload was refused must sync from its head before the append.
    let error = world
        .verify_links(&first_links, &Request::Full, OWNER, Some(second.head()))
        .unwrap_err();
    assert_eq!(error.reason, VerifyErrorReason::PinMismatch);
}

/// A device that has not seen a revocation keeps signing with the revoked key. Its link and the
/// revocation occupy the same position.
#[test]
fn stale_device_hides_revocation() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 2);
    let first = (world.keys[0].slot, world.keys[0].id.clone());
    let second = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let second_slot = world.ctx.add_local_signing_key(second.clone());
    world.server.keys.push(second.to_verifying_key());
    world
        .append(0, Message::AddKey(signature_key_body(&second)), first.0)
        .unwrap();

    let mut offline = world.verify(&Request::Full, OWNER, None).unwrap();
    let before_revocation = world.server.links.clone();
    world
        .append(0, revoke(first.1.clone()), second_slot)
        .unwrap();

    let stale_link = offline
        .append(flag(1), first.0, now(), &world.registry, &world.ctx)
        .unwrap();
    let hidden = [before_revocation, vec![stale_link]].concat();

    let read = world
        .verify_links(&hidden, &Request::Full, OWNER, None)
        .unwrap();
    assert!(read.key_at(&first.1, read.head().sequence).is_some());
}

/// Revoking a stolen key leaves the keys that the thief added with it.
#[test]
fn thief_survives_revocation() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 3);
    let stolen = (world.keys[0].slot, world.keys[0].id.clone());

    let thief = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let thief_slot = world.ctx.add_local_signing_key(thief.clone());
    let replacement = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let replacement_slot = world.ctx.add_local_signing_key(replacement.clone());
    world
        .server
        .keys
        .extend([thief.to_verifying_key(), replacement.to_verifying_key()]);

    // The thief adds a key, then the owner rotates away from the stolen key.
    world
        .append(0, Message::AddKey(signature_key_body(&thief)), stolen.0)
        .unwrap();
    let mut owner = world.verify(&Request::Full, OWNER, None).unwrap();
    let mut push = |world: &mut World, message: Message, signer| {
        let link = owner
            .append(message, signer, now(), &world.registry, &world.ctx)
            .unwrap();
        world.server.links.push(link);
    };
    push(
        &mut world,
        Message::AddKey(signature_key_body(&replacement)),
        stolen.0,
    );
    push(&mut world, revoke(stolen.1), replacement_slot);

    // The thief's key locks the owner out.
    let replacement_id = signature_key_body(&replacement).key_id;
    push(&mut world, revoke(replacement_id), thief_slot);

    let read = world.verify(&Request::Full, OWNER, None).unwrap();
    let valid: Vec<_> = read
        .keys()
        .iter()
        .filter(|key| key.key_type == KeyType::Signature && key.revoked.is_none())
        .map(|key| key.key_id.clone())
        .collect();
    assert_eq!(valid, [signature_key_body(&thief).key_id]);
}

/// Without a proof of possession, an actor can claim a key of another actor.
#[test]
fn foreign_key_can_be_claimed() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 4);
    let other_store = KeyStore::default();
    let other = World::new(&other_store, 5);
    let signer = world.keys[0].slot;
    let claimed = signature_key_body(&other.keys[0].key);

    world
        .append(0, Message::AddKey(claimed.clone()), signer)
        .unwrap();

    let read = world.verify(&Request::Full, OWNER, None).unwrap();
    assert!(read.key_at(&claimed.key_id, 1).is_some());
    assert_ne!(world.actor, other.actor);
}

/// The outer link is public and commits to the inner message without a random value. A reader who
/// may not read `add_member` finds the member by hashing every candidate.
#[test]
fn withheld_message_is_guessed() {
    const CANDIDATES: u8 = 100;
    const CLOCK_WINDOW_MS: u64 = 500;
    let member = [42u8; 16];

    let store = KeyStore::default();
    let mut world = World::new(&store, 6);
    let signer = world.keys[0].slot;
    let message = Message::Application {
        message_type: ADD_MEMBER,
        body: member.to_vec(),
    };
    world.append(0, message, signer).unwrap();

    let served = world.server.serve(&Request::Full, Visibility::Public);
    assert!(served[1].inner.is_none());
    let outer = Outer::parse(&served[1].outer);

    // The reader saw the upload time, and guesses the creation time around it.
    let upload_time = now().timestamp_millis() as u64 + 200;
    let times = upload_time - CLOCK_WINDOW_MS..=upload_time;
    let recovered = times
        .flat_map(|time| (0..CANDIDATES).map(move |candidate| (time, [candidate; 16])))
        .find(|(time, candidate)| {
            let inner = wire::encode_inner_at(
                *time,
                outer.sequence,
                outer.message_type,
                candidate.to_vec(),
            );
            wire::inner_hash(&inner) == outer.inner_hash
        })
        .map(|(_, candidate)| candidate);

    assert_eq!(recovered, Some(member));
}

/// A client without a newer message type in its registry rejects the log, including its key events.
#[test]
fn new_type_blocks_old_client() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 7);
    let signer = world.keys[0].slot;
    world.append(0, flag(1), signer).unwrap();
    world.registry = Registry::new();

    let error = world
        .verify(&Request::Sparse(Default::default()), OWNER, None)
        .unwrap_err();
    assert_eq!(error.reason, VerifyErrorReason::UnknownType);
}

/// The result does not tell a reader that a message it asked for was withheld for lack of
/// entitlement.
#[test]
fn withholding_is_not_reported() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 8);
    let signer = world.keys[0].slot;
    let message = Message::Application {
        message_type: ADD_MEMBER,
        body: vec![],
    };
    world.append(0, message, signer).unwrap();

    let request = Request::Sparse([ADD_MEMBER].into());
    let read = world.verify(&request, Visibility::Public, None).unwrap();
    assert_eq!(read.messages().len(), 1);
    assert_eq!(read.head().sequence, 1);
}

/// `privileged` is one level for the whole log, while the specification grants it per scope. An
/// administrator of one organization cannot read the log of a member of two.
#[test]
fn entitlement_is_not_scoped() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 9);
    let signer = world.keys[0].slot;
    for organization in [1, 2] {
        let message = Message::Application {
            message_type: ADD_MEMBER,
            body: vec![organization],
        };
        world.append(0, message, signer).unwrap();
    }

    // The server withholds the message of the other organization.
    let mut served = world.server.links.clone();
    served[2].inner = None;
    let error = world
        .verify_links(&served, &Request::Full, Visibility::Privileged, None)
        .unwrap_err();
    assert_eq!(error.reason, VerifyErrorReason::MissingInner);

    // As a public reader, the administrator does not notice that both are withheld.
    served[1].inner = None;
    world
        .verify_links(&served, &Request::Full, Visibility::Public, None)
        .unwrap();
}
