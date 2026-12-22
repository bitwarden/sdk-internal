//! A malicious server, alone or with a stolen signing key.

use bitwarden_crypto::{
    CoseSerializable, CoseSign1Bytes, KeyStore, SignedObject, SigningKey, SigningNamespace,
};
use bitwarden_trust_log::{EncodedLink, KeyScope, Pin, TrustLog, VerifyErrorReason, Visibility};
use ciborium::Value;
use rand::RngExt;
use serde_bytes::ByteArray;

use crate::{
    honest::all_requests,
    server::{Request, serve},
    wire::{self, ADD_KEY, Outer, REVOKE_KEY},
    world::{SET_FLAG, World, now},
};

const SEEDS: u64 = 8;
const HISTORY_LENGTH: usize = 24;
const PUBLIC: u8 = 0;
const PRIVILEGED: u8 = 1;
const OWNER: Visibility = Visibility::Private;

/// Runs `scenario` on several random histories that contain a revoked signature key.
fn for_each_world(scenario: impl Fn(&mut World)) {
    for seed in 0..SEEDS {
        let store = KeyStore::default();
        let mut world = World::with_history(&store, seed, HISTORY_LENGTH);
        while world.revoked_signers().is_empty() {
            world.step();
        }
        scenario(&mut world);
    }
}

fn sparse() -> Request {
    Request::Sparse(Default::default())
}

fn assert_rejected(
    world: &World,
    links: &[EncodedLink],
    request: &Request,
    sequence: usize,
    reason: VerifyErrorReason,
) {
    let error = world
        .verify_links(&serve(links, request, OWNER), request, OWNER, None)
        .unwrap_err();
    assert_eq!((error.sequence, error.reason), (sequence as u64, reason));
}

fn assert_always_rejected(
    world: &World,
    links: &[EncodedLink],
    sequence: usize,
    reason: VerifyErrorReason,
) {
    for request in all_requests() {
        assert_rejected(world, links, &request, sequence, reason);
    }
}

fn position_of(links: &[EncodedLink], message_type: u16) -> usize {
    links
        .iter()
        .position(|link| Outer::parse(&link.outer).message_type == message_type)
        .unwrap()
}

fn valid_key(world: &World) -> SigningKey {
    world.valid_signers()[0].key.clone()
}

#[test]
fn dropped_link() {
    for_each_world(|world| {
        for index in 0..world.server.links.len() - 1 {
            let mut links = world.server.links.clone();
            links.remove(index);
            assert_always_rejected(world, &links, index, VerifyErrorReason::SequenceGap);
        }
    });
}

#[test]
fn dropped_and_renumbered_link() {
    for_each_world(|world| {
        let mut links = world.server.links.clone();
        let index = links.len() / 2;
        links.remove(index);

        let mut outer = Outer::parse(&links[index].outer);
        outer.sequence -= 1;
        links[index].outer = outer.encode();

        assert_always_rejected(world, &links, index, VerifyErrorReason::BrokenChain);
    });
}

#[test]
fn reordering_links_is_detected() {
    for_each_world(|world| {
        let mut links = world.server.links.clone();
        let index = links.len() / 2;
        links.swap(index, index + 1);

        assert_always_rejected(world, &links, index, VerifyErrorReason::SequenceGap);
    });
}

/// The server serves an old link again as the newest one.
#[test]
fn replayed_link() {
    for_each_world(|world| {
        let honest = world.server.links.clone();
        for link in &honest {
            let links = [honest.as_slice(), std::slice::from_ref(link)].concat();
            assert_always_rejected(world, &links, honest.len(), VerifyErrorReason::SequenceGap);
        }
    });
}

/// The same actor and key start two logs. Links of one do not continue the other.
#[test]
fn link_of_another_log() {
    for_each_world(|world| {
        let signer = world.keys[0].slot;
        let later = now() + chrono::Duration::seconds(1);
        let (mut other, _) = TrustLog::create(world.actor, signer, later, &world.ctx).unwrap();
        let message = world.random_application_message();
        let link = other
            .append(message, signer, later, &world.registry, &world.ctx)
            .unwrap();

        let links = [world.server.links[0].clone(), link];
        assert_always_rejected(world, &links, 1, VerifyErrorReason::BrokenChain);
    });
}

/// A signature the actor made for another purpose is not a signature on a link.
#[test]
fn signature_of_other_namespace() {
    for_each_world(|world| {
        let key = valid_key(world);
        let index = world.server.links.len();
        for namespace in [
            SigningNamespace::SignedPublicKey,
            SigningNamespace::SecurityState,
        ] {
            let mut links = world.server.links.clone();
            let mut link = wire::forge(&links, SET_FLAG.0, PUBLIC, vec![], &key);
            let hash = ByteArray::new(wire::outer_hash(&link.outer));
            link.signature = Some(key.sign(&hash, &namespace).unwrap());
            links.push(link);

            assert_always_rejected(world, &links, index, VerifyErrorReason::InvalidSignature);
        }
    });
}

#[test]
fn link_signed_by_unknown_key() {
    for_each_world(|world| {
        let attacker = SigningKey::make(bitwarden_crypto::SignatureAlgorithm::MlDsa44);
        let mut links = world.server.links.clone();
        let index = links.len();
        links.push(wire::forge(&links, SET_FLAG.0, PUBLIC, vec![], &attacker));

        world.server.keys.push(attacker.to_verifying_key());
        assert_always_rejected(world, &links, index, VerifyErrorReason::SignerNotValid);
    });
}

#[test]
fn signature_of_another_link() {
    for_each_world(|world| {
        let mut links = world.server.links.clone();
        let index = links.len();
        let mut forged = wire::forge(&links, SET_FLAG.0, PUBLIC, vec![], &valid_key(world));
        let other = wire::forge(&links, SET_FLAG.0, PUBLIC, vec![1], &valid_key(world));
        forged.signature = other.signature;
        links.push(forged);

        assert_always_rejected(world, &links, index, VerifyErrorReason::InvalidSignature);
    });
}

#[test]
fn withheld_public_key() {
    for_each_world(|world| {
        world.server.keys.clear();
        let links = world.server.links.clone();
        assert_always_rejected(world, &links, 0, VerifyErrorReason::UnknownKey);
    });
}

#[test]
fn withheld_head_signature() {
    for_each_world(|world| {
        let mut links = world.server.links.clone();
        let head = links.len() - 1;
        links[head].signature = None;
        assert_always_rejected(world, &links, head, VerifyErrorReason::MissingSignature);
    });
}

#[test]
fn hidden_revocation() {
    for_each_world(|world| {
        let mut links = world.server.links.clone();
        let index = position_of(&links, REVOKE_KEY);
        links[index].inner = None;
        assert_always_rejected(world, &links, index, VerifyErrorReason::MissingInner);

        // Claiming a higher confidentiality does not excuse it.
        let mut outer = Outer::parse(&links[index].outer);
        outer.visibility = PRIVILEGED;
        links[index].outer = outer.encode();
        assert_always_rejected(world, &links, index, VerifyErrorReason::VisibilityMismatch);
    });
}

#[test]
fn unrequested_message_withheld() {
    for_each_world(|world| {
        let mut links = world.server.links.clone();
        let flag = wire::forge(&links, SET_FLAG.0, PUBLIC, vec![], &valid_key(world));
        links.push(flag);
        let index = links.len() - 1;
        links[index].inner = None;

        assert_rejected(
            world,
            &links,
            &Request::Full,
            index,
            VerifyErrorReason::MissingInner,
        );
        world
            .verify_links(&serve(&links, &sparse(), OWNER), &sparse(), OWNER, None)
            .unwrap();
    });
}

#[test]
fn swapped_inner_message() {
    for_each_world(|world| {
        let mut links = world.server.links.clone();
        let revocation = position_of(&links, REVOKE_KEY);
        links[revocation].inner = links[0].inner.clone();
        assert_always_rejected(world, &links, revocation, VerifyErrorReason::InnerMismatch);
    });
}

#[test]
fn inner_sequence_mismatch() {
    for_each_world(|world| {
        let mut links = world.server.links.clone();
        let index = links.len();
        let inner = wire::encode_inner(0, SET_FLAG.0, vec![]);
        let outer = Outer {
            version: 1,
            sequence: index as u64,
            previous: wire::outer_hash(&links[index - 1].outer),
            inner_hash: wire::inner_hash(&inner),
            message_type: SET_FLAG.0,
            visibility: PUBLIC,
        };
        links.push(wire::sign(outer.encode(), inner, &valid_key(world)));

        assert_rejected(
            world,
            &links,
            &Request::Full,
            index,
            VerifyErrorReason::InnerMismatch,
        );
    });
}

#[test]
fn revoked_key_cannot_extend() {
    for_each_world(|world| {
        let stolen = world.revoked_signers()[0].key.clone();
        let mut links = world.server.links.clone();
        let index = links.len();
        links.push(wire::forge(&links, SET_FLAG.0, PUBLIC, vec![], &stolen));
        assert_always_rejected(world, &links, index, VerifyErrorReason::SignerNotValid);
    });
}

#[test]
fn a_key_cannot_revoke_itself() {
    for_each_world(|world| {
        let signer = world.valid_signers()[0];
        let mut links = world.server.links.clone();
        let index = links.len();
        links.push(wire::forge(
            &links,
            REVOKE_KEY,
            PUBLIC,
            wire::revoke_key_body(&signer.id),
            &signer.key,
        ));
        assert_always_rejected(world, &links, index, VerifyErrorReason::SelfRevocation);
    });
}

#[test]
fn invite_key_cannot_sign() {
    for_each_world(|world| {
        while !world
            .keys
            .iter()
            .any(|key| key.scope == KeyScope::InviteLink)
        {
            world.step();
        }
        let invite = world
            .keys
            .iter()
            .find(|key| key.scope == KeyScope::InviteLink)
            .unwrap()
            .key
            .clone();

        let mut links = world.server.links.clone();
        let index = links.len();
        links.push(wire::forge(&links, SET_FLAG.0, PUBLIC, vec![], &invite));
        assert_always_rejected(world, &links, index, VerifyErrorReason::SignerNotValid);
    });
}

#[test]
fn second_genesis_body() {
    for_each_world(|world| {
        let mut links = world.server.links.clone();
        let index = links.len();
        let genesis: Vec<Value> =
            ciborium::from_reader(links[0].inner.as_ref().unwrap().as_slice()).unwrap();
        let body = genesis.last().unwrap().as_bytes().unwrap().clone();

        links.push(wire::forge(
            &links,
            ADD_KEY,
            PUBLIC,
            body,
            &valid_key(world),
        ));
        assert_always_rejected(world, &links, index, VerifyErrorReason::InvalidBody);
    });
}

#[test]
fn log_of_another_actor() {
    for_each_world(|world| {
        let store = KeyStore::default();
        let other = World::with_history(&store, SEEDS, HISTORY_LENGTH);
        world.server.keys = other
            .keys
            .iter()
            .map(|key| key.key.to_verifying_key())
            .collect();
        assert_always_rejected(world, &other.server.links, 0, VerifyErrorReason::WrongActor);
    });
}

#[test]
fn unknown_version_or_type() {
    for_each_world(|world| {
        let mut links = world.server.links.clone();
        let index = links.len();
        links.push(wire::forge(
            &links,
            u16::MAX,
            PUBLIC,
            vec![],
            &valid_key(world),
        ));
        assert_always_rejected(world, &links, index, VerifyErrorReason::UnknownType);

        let mut outer = Outer::parse(&links[index].outer);
        for version in [0, 2] {
            outer.version = version;
            links[index].outer = outer.encode();
            assert_always_rejected(world, &links, index, VerifyErrorReason::UnsupportedVersion);
        }
    });
}

#[test]
fn random_corruption() {
    for_each_world(|world| {
        let honest = world.verify(&Request::Full, OWNER, None).unwrap();

        for index in 0..world.server.links.len() {
            for part in 0..3 {
                let mut links = world.server.links.clone();
                let Some(link) = corrupt(&links[index], part, world) else {
                    continue;
                };
                links[index] = link;

                if let Ok(log) = world.verify_links(&links, &Request::Full, OWNER, None) {
                    assert_eq!(log, honest);
                }
            }
        }
    });
}

/// Flips one random bit in one part of a link. Returns `None` if the part no longer parses.
fn corrupt(link: &EncodedLink, part: usize, world: &mut World) -> Option<EncodedLink> {
    let mut flip = |mut bytes: Vec<u8>| {
        let index = world.rng.random_range(0..bytes.len());
        bytes[index] ^= 1 << world.rng.random_range(0..8);
        bytes
    };

    let mut link = link.clone();
    match part {
        0 => link.outer = flip(link.outer),
        1 => link.inner = link.inner.map(flip),
        _ => {
            let bytes = flip(link.signature?.to_cose().as_ref().to_vec());
            link.signature = Some(SignedObject::from_cose(&CoseSign1Bytes::from(bytes)).ok()?);
        }
    }
    Some(link)
}

/// Truncation is only detected by a reader that pinned a later position.
#[test]
fn truncation_needs_a_pin() {
    for_each_world(|world| {
        let head = world.verify(&Request::Full, OWNER, None).unwrap().head();
        let revocation = position_of(&world.server.links, REVOKE_KEY);
        let truncated = &world.server.links[..revocation];

        for request in all_requests() {
            let served = serve(truncated, &request, OWNER);
            world.verify_links(&served, &request, OWNER, None).unwrap();

            let error = world
                .verify_links(&served, &request, OWNER, Some(head))
                .unwrap_err();
            assert_eq!(error.reason, VerifyErrorReason::PinMismatch);
        }
    });
}

/// A server holding a revoked key can fork the log at a point where the key was still valid. Only
/// a reader that pinned a position after the fork detects it.
#[test]
fn fork_needs_a_pin() {
    for_each_world(|world| {
        let honest = world.verify(&Request::Full, OWNER, None).unwrap();
        let stolen = world.revoked_signers()[0];
        let revoked_at = honest
            .keys()
            .iter()
            .find(|key| key.key_id == stolen.id)
            .and_then(|key| key.revoked)
            .map(|(sequence, _)| sequence as usize)
            .unwrap();

        let mut fork = world.server.links[..revoked_at].to_vec();
        fork.push(wire::forge(&fork, SET_FLAG.0, PUBLIC, vec![], &stolen.key));

        for request in all_requests() {
            let served = serve(&fork, &request, OWNER);
            world.verify_links(&served, &request, OWNER, None).unwrap();

            let revocation = Pin {
                actor: world.actor,
                sequence: revoked_at as u64,
                hash: bitwarden_trust_log::LinkHash::from_bytes(wire::outer_hash(
                    &world.server.links[revoked_at].outer,
                )),
            };
            let error = world
                .verify_links(&served, &request, OWNER, Some(revocation))
                .unwrap_err();
            assert_eq!(error.reason, VerifyErrorReason::PinMismatch);
        }
    });
}

/// Sparse replay trusts the head's signer for skipped links. A bad link below a valid head passes
/// sparse replay and fails full replay. Appending requires a verified log, so an honest device does
/// not sign on top of a bad head.
#[test]
fn sparse_skips_bad_link() {
    for_each_world(|world| {
        let stolen = world.revoked_signers()[0].key.clone();
        let mut links = world.server.links.clone();
        let index = links.len();
        links.push(wire::forge(&links, SET_FLAG.0, PUBLIC, vec![], &stolen));
        links.push(wire::forge(
            &links,
            SET_FLAG.0,
            PUBLIC,
            vec![],
            &valid_key(world),
        ));

        assert_rejected(
            world,
            &links,
            &Request::Full,
            index,
            VerifyErrorReason::SignerNotValid,
        );
        world
            .verify_links(&serve(&links, &sparse(), OWNER), &sparse(), OWNER, None)
            .unwrap();
    });
}

#[test]
fn an_empty_log_is_rejected() {
    let store = KeyStore::default();
    let world = World::new(&store, 0);
    let error = world
        .verify_links(&[], &Request::Full, OWNER, None)
        .unwrap_err();
    assert_eq!(error.reason, VerifyErrorReason::Empty);
}
