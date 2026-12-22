//! Malformed input: genesis links, bodies and encodings a valid signer could produce, and
//! appends that are refused.

use bitwarden_crypto::{
    CoseKeyBytes, CoseKeyThumbprint, CoseKeyThumbprintExt, CoseSerializable, KeyId, KeyStore,
    PrivateKey, PublicKeyEncryptionAlgorithm, SignatureAlgorithm, SigningKey,
};
use bitwarden_trust_log::{
    ActorId, ActorKind, AddKeyBody, AppendError, EncodedLink, KeyAlgorithm, KeyScope, KeyType,
    Message, MessageType, Pin, Registry, RegistryError, TrustLog, VerifyErrorReason, Visibility,
};
use chrono::DateTime;
use ciborium::Value;

use crate::{
    honest::all_requests,
    server::{Request, serve},
    wire::{self, ADD_KEY, Outer, REVOKE_KEY},
    world::{APPLICATION_TYPES, ENTITLEMENTS, SET_FLAG, World, now, registered_visibility},
};

const OWNER: Visibility = Visibility::Private;
const PUBLIC: u8 = 0;

fn body_of(world: &World) -> AddKeyBody {
    AddKeyBody::signature_key(&world.keys[0].key.to_verifying_key(), KeyScope::Default).unwrap()
}

fn assert_rejected(world: &World, links: &[EncodedLink], reason: VerifyErrorReason) {
    for request in all_requests() {
        let error = world
            .verify_links(&serve(links, &request, OWNER), &request, OWNER, None)
            .unwrap_err();
        assert_eq!(error.sequence as usize, links.len() - 1);
        assert_eq!(error.reason, reason);
    }
}

/// Appends a validly signed link with an arbitrary body.
fn with_body(world: &World, message_type: u16, body: Vec<u8>) -> Vec<EncodedLink> {
    let mut links = world.server.links.clone();
    links.push(wire::forge(
        &links,
        message_type,
        PUBLIC,
        body,
        &world.keys[0].key,
    ));
    links
}

#[test]
fn genesis_adds_actor_key() {
    let store = KeyStore::default();
    let world = World::new(&store, 0);
    let key = &world.keys[0].key;
    let body = body_of(&world);
    let genesis = |body: Vec<u8>| vec![wire::forge(&[], ADD_KEY, PUBLIC, body, key)];

    let no_actor = wire::add_key_body(&body, None);
    assert_rejected(&world, &genesis(no_actor), VerifyErrorReason::InvalidBody);

    let invite = AddKeyBody {
        scope: KeyScope::InviteLink,
        ..body.clone()
    };
    let invite = wire::add_key_body(&invite, Some(world.actor));
    assert_rejected(&world, &genesis(invite), VerifyErrorReason::InvalidBody);

    let encryption = AddKeyBody {
        key_type: KeyType::PublicKeyEncryption,
        algorithm: KeyAlgorithm::Rsa,
        ..body.clone()
    };
    let encryption = wire::add_key_body(&encryption, Some(world.actor));
    assert_rejected(&world, &genesis(encryption), VerifyErrorReason::InvalidBody);

    let organization = ActorId {
        kind: ActorKind::Organization,
        ..world.actor
    };
    let organization = wire::add_key_body(&body, Some(organization));
    assert_rejected(
        &world,
        &genesis(organization),
        VerifyErrorReason::WrongActor,
    );

    let valid = genesis(wire::add_key_body(&body, Some(world.actor)));
    world
        .verify_links(&valid, &Request::Full, OWNER, None)
        .unwrap();
}

#[test]
fn genesis_is_a_key_event() {
    let store = KeyStore::default();
    let world = World::new(&store, 0);
    let key = &world.keys[0].key;

    let revocation = wire::revoke_key_body(&world.keys[0].id);
    let revocation = wire::forge(&[], REVOKE_KEY, PUBLIC, revocation, key);
    assert_rejected(&world, &[revocation], VerifyErrorReason::InvalidBody);

    let mut links = vec![wire::forge(&[], SET_FLAG.0, PUBLIC, vec![], key)];
    assert_rejected(&world, &links, VerifyErrorReason::InvalidBody);

    // The error names the genesis link, also if later links would fail.
    let add_key = wire::add_key_body(&body_of(&world), Some(world.actor));
    links.push(wire::forge(&links, ADD_KEY, PUBLIC, add_key, key));
    for request in all_requests() {
        let error = world
            .verify_links(&links, &request, OWNER, None)
            .unwrap_err();
        assert_eq!(
            (error.sequence, error.reason),
            (0, VerifyErrorReason::InvalidBody)
        );
    }
}

#[test]
fn genesis_is_self_signed() {
    let store = KeyStore::default();
    let world = World::new(&store, 0);
    let other = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let body = wire::add_key_body(&body_of(&world), Some(world.actor));

    let genesis = wire::forge(&[], ADD_KEY, PUBLIC, body, &other);
    assert_rejected(&world, &[genesis], VerifyErrorReason::SignerNotValid);
}

#[test]
fn invalid_key_events() {
    let store = KeyStore::default();
    let world = World::new(&store, 0);
    let existing = body_of(&world);
    let new_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let new_body =
        AddKeyBody::signature_key(&new_key.to_verifying_key(), KeyScope::Default).unwrap();

    let same_key_with_new_id = AddKeyBody {
        key_id: new_body.key_id.clone(),
        ..existing.clone()
    };
    let new_key_with_same_id = AddKeyBody {
        key_id: existing.key_id.clone(),
        ..new_body.clone()
    };
    let wrong_algorithm = AddKeyBody {
        algorithm: KeyAlgorithm::Rsa,
        ..new_body.clone()
    };
    for body in [
        existing,
        same_key_with_new_id,
        new_key_with_same_id,
        wrong_algorithm,
    ] {
        let links = with_body(&world, ADD_KEY, wire::add_key_body(&body, None));
        assert_rejected(&world, &links, VerifyErrorReason::InvalidBody);
    }

    let unknown = wire::revoke_key_body(&new_body.key_id);
    let links = with_body(&world, REVOKE_KEY, unknown);
    assert_rejected(&world, &links, VerifyErrorReason::InvalidBody);

    for message_type in [ADD_KEY, REVOKE_KEY] {
        let links = with_body(&world, message_type, vec![0xff]);
        assert_rejected(&world, &links, VerifyErrorReason::InvalidBody);
    }
}

#[test]
fn only_genesis_names_actor() {
    let store = KeyStore::default();
    let world = World::new(&store, 0);
    let new_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let body = AddKeyBody::signature_key(&new_key.to_verifying_key(), KeyScope::Default).unwrap();

    let with_actor = wire::add_key_body(&body, Some(world.actor));
    let links = with_body(&world, ADD_KEY, with_actor);
    assert_rejected(&world, &links, VerifyErrorReason::InvalidBody);

    let without_actor = wire::add_key_body(&body, None);
    let links = with_body(&world, ADD_KEY, without_actor);
    world
        .verify_links(&links, &Request::Full, OWNER, None)
        .unwrap();
}

#[test]
fn unknown_enum_values() {
    const UNKNOWN: u8 = 9;

    let store = KeyStore::default();
    let world = World::new(&store, 0);
    let revocation = wire::encode(&Value::Array(vec![
        Value::Bytes(vec![0; 16]),
        UNKNOWN.into(),
    ]));
    let links = with_body(&world, REVOKE_KEY, revocation);
    assert_rejected(&world, &links, VerifyErrorReason::InvalidBody);

    let mut links = with_body(&world, SET_FLAG.0, vec![]);
    let mut outer = Outer::parse(&links[1].outer);
    outer.visibility = UNKNOWN;
    links[1].outer = outer.encode();
    assert_rejected(&world, &links, VerifyErrorReason::InvalidEncoding);
}

/// Adds `body` for `key`, then signs a link with `key`.
fn signed_by_added_key(world: &World, body: &AddKeyBody, key: &SigningKey) -> Vec<EncodedLink> {
    let mut links = with_body(world, ADD_KEY, wire::add_key_body(body, None));
    links.push(wire::forge(&links, SET_FLAG.0, PUBLIC, vec![], key));
    links
}

#[test]
fn encryption_key_cannot_sign() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 0);
    let key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    world.server.keys.push(key.to_verifying_key());

    let body = AddKeyBody {
        key_type: KeyType::PublicKeyEncryption,
        algorithm: KeyAlgorithm::Rsa,
        ..AddKeyBody::signature_key(&key.to_verifying_key(), KeyScope::Default).unwrap()
    };
    let links = signed_by_added_key(&world, &body, &key);
    assert_rejected(&world, &links, VerifyErrorReason::SignerNotValid);
}

#[test]
fn mislabelled_key_cannot_sign() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 0);
    let key = SigningKey::make(SignatureAlgorithm::Ed25519);
    world.server.keys.push(key.to_verifying_key());

    let signature = wire::forge(&[], SET_FLAG.0, PUBLIC, vec![], &key).signature;
    let body = AddKeyBody {
        key_id: signature.unwrap().signed_by_id().unwrap(),
        thumbprint: key.thumbprint().unwrap(),
        key_type: KeyType::Signature,
        algorithm: KeyAlgorithm::MlDsa,
        scope: KeyScope::Default,
    };
    let links = signed_by_added_key(&world, &body, &key);
    assert_rejected(&world, &links, VerifyErrorReason::UnknownKey);
}

#[test]
fn entitlement_is_enforced() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 0);
    let signer = world.keys[0].slot;

    for message_type in APPLICATION_TYPES {
        let message = Message::Application {
            message_type,
            body: vec![],
        };
        world.append(0, message, signer).unwrap();
        let mut links = world.server.links.clone();
        links.last_mut().unwrap().inner = None;

        for entitlement in ENTITLEMENTS {
            // Earlier messages are served as far as the reader is entitled to them.
            let served = serve(&links, &Request::Full, entitlement);
            let result = world.verify_links(&served, &Request::Full, entitlement, None);
            if registered_visibility(message_type) <= entitlement {
                assert_eq!(result.unwrap_err().reason, VerifyErrorReason::MissingInner);
            } else {
                result.unwrap();
            }
        }
    }
}

#[test]
fn a_key_cannot_be_revoked_twice() {
    let store = KeyStore::default();
    let mut world = World::with_history(&store, 0, 10);
    while world.revoked_signers().is_empty() {
        world.step();
    }

    let revoked = wire::revoke_key_body(&world.revoked_signers()[0].id);
    let signer = world.valid_signers()[0].key.clone();
    let mut links = world.server.links.clone();
    links.push(wire::forge(&links, REVOKE_KEY, PUBLIC, revoked, &signer));
    assert_rejected(&world, &links, VerifyErrorReason::InvalidBody);
}

#[test]
fn inner_type_mismatch() {
    let store = KeyStore::default();
    let world = World::new(&store, 0);
    let mut links = with_body(&world, SET_FLAG.0, vec![]);
    let inner = wire::encode_inner(1, REVOKE_KEY, vec![]);
    let mut outer = Outer::parse(&links[1].outer);
    outer.inner_hash = wire::inner_hash(&inner);
    links[1] = wire::sign(outer.encode(), inner, &world.keys[0].key);

    let error = world
        .verify_links(&links, &Request::Full, OWNER, None)
        .unwrap_err();
    assert_eq!(error.reason, VerifyErrorReason::InnerMismatch);
}

#[test]
fn malformed_encodings() {
    let store = KeyStore::default();
    let world = World::new(&store, 0);
    let valid = with_body(&world, SET_FLAG.0, vec![]);
    let deeply_nested = vec![0x81; 100_000];
    let huge_array = vec![0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let with_trailing_byte = [valid[1].outer.clone(), vec![0]].concat();

    for outer in [
        vec![],
        vec![0x80],
        deeply_nested.clone(),
        huge_array.clone(),
        with_trailing_byte,
    ] {
        let mut links = valid.clone();
        links[1].outer = outer;
        let error = world
            .verify_links(&links, &Request::Full, OWNER, None)
            .unwrap_err();
        assert_eq!(error.reason, VerifyErrorReason::InvalidEncoding);
    }

    let version_only = wire::encode(&Value::Array(vec![1.into()]));
    for inner in [vec![], vec![0x80], deeply_nested, huge_array, version_only] {
        let mut links = valid.clone();
        let mut outer = Outer::parse(&links[1].outer);
        outer.inner_hash = wire::inner_hash(&inner);
        links[1] = wire::sign(outer.encode(), inner, &world.keys[0].key);
        let error = world
            .verify_links(&links, &Request::Full, OWNER, None)
            .unwrap_err();
        assert_eq!(error.reason, VerifyErrorReason::InvalidEncoding);
    }
}

#[test]
fn pin_of_another_actor() {
    let store = KeyStore::default();
    let world = World::new(&store, 0);
    let head = world.verify(&Request::Full, OWNER, None).unwrap().head();
    let pin = Pin {
        actor: ActorId {
            kind: ActorKind::Provider,
            ..head.actor
        },
        ..head
    };

    let error = world.verify(&Request::Full, OWNER, Some(pin)).unwrap_err();
    assert_eq!(error.reason, VerifyErrorReason::PinMismatch);
}

#[test]
fn unsupported_appends() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 0);
    let signer = world.keys[0].slot;
    let application = |message_type| Message::Application {
        message_type,
        body: vec![],
    };

    for message_type in [
        MessageType::ADD_KEY,
        MessageType::REVOKE_KEY,
        MessageType(u16::MAX),
    ] {
        let result = world.append(0, application(message_type), signer);
        assert!(matches!(result, Err(AppendError::UnknownType(_))));
    }

    let stranger = world.ctx.make_signing_key(SignatureAlgorithm::MlDsa44);
    let result = world.append(0, application(SET_FLAG), stranger);
    assert!(matches!(result, Err(AppendError::SignerNotValid)));

    let unknown = crate::world::revoke(KeyId::from([0; 16]));
    let result = world.append(0, unknown, signer);
    assert!(matches!(result, Err(AppendError::KeyNotFound)));

    let wrong_algorithm = AddKeyBody {
        key_id: KeyId::from([1; 16]),
        thumbprint: CoseKeyThumbprint::from_bytes([1; 32]),
        key_type: KeyType::PublicKeyEncryption,
        algorithm: KeyAlgorithm::MlDsa,
        scope: KeyScope::Default,
    };
    let result = world.append(0, Message::AddKey(wrong_algorithm), signer);
    assert!(matches!(result, Err(AppendError::UnsupportedKey)));

    let ed25519 = world.ctx.make_signing_key(SignatureAlgorithm::Ed25519);
    let result = TrustLog::create(world.actor, ed25519, now(), &world.ctx);
    assert!(matches!(result, Err(AppendError::UnsupportedKey)));

    let before_epoch = DateTime::from_timestamp(-1, 0).unwrap();
    let result = TrustLog::create(world.actor, signer, before_epoch, &world.ctx);
    assert!(matches!(result, Err(AppendError::InvalidTime)));
}

/// Returns a copy of `key` with another key id.
fn with_key_id(key: &SigningKey, key_id: [u8; 16]) -> SigningKey {
    const KEY_ID_LABEL: i64 = 2;

    let mut cose_key: Value = ciborium::from_reader(key.to_cose().as_ref()).unwrap();
    let (_, value) = cose_key
        .as_map_mut()
        .unwrap()
        .iter_mut()
        .find(|(label, _)| *label == Value::from(KEY_ID_LABEL))
        .unwrap();
    *value = Value::Bytes(key_id.to_vec());

    SigningKey::from_cose(&CoseKeyBytes::from(wire::encode(&cose_key))).unwrap()
}

/// Verifiers find the signer by the key id in the signature, so a link signed under another id
/// than the logged one would never verify.
#[test]
fn append_checks_the_key_id() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 0);
    let first = world.keys[0].slot;
    let flag = Message::Application {
        message_type: SET_FLAG,
        body: vec![],
    };

    let local_copy = with_key_id(&world.keys[0].key, [9; 16]);
    let local_copy = world.ctx.add_local_signing_key(local_copy);
    let result = world.append(0, flag.clone(), local_copy);
    assert!(matches!(result, Err(AppendError::SignerNotValid)));

    let logged_id = world.keys[0].id.clone().into();
    let other_key = with_key_id(&SigningKey::make(SignatureAlgorithm::MlDsa44), logged_id);
    let other_key = world.ctx.add_local_signing_key(other_key);
    let result = world.append(0, flag.clone(), other_key);
    assert!(matches!(result, Err(AppendError::SignerNotValid)));

    let key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let body = AddKeyBody {
        key_id: KeyId::from([7; 16]),
        ..AddKeyBody::signature_key(&key.to_verifying_key(), KeyScope::Default).unwrap()
    };
    world.append(0, Message::AddKey(body), first).unwrap();
    let mislabelled = world.ctx.add_local_signing_key(key);
    let result = world.append(0, flag, mislabelled);
    assert!(matches!(result, Err(AppendError::SignerNotValid)));

    world.verify(&Request::Full, OWNER, None).unwrap();
}

#[test]
fn an_rsa_key_can_be_added() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 0);
    let signer = world.keys[0].slot;
    let public_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1).to_public_key();
    let key_id = KeyId::from([7; 16]);
    let body = AddKeyBody::encryption_key(key_id.clone(), &public_key, KeyScope::Default).unwrap();
    world.append(0, Message::AddKey(body), signer).unwrap();

    let log = world.verify(&Request::Full, OWNER, None).unwrap();
    let key = log.key_at(&key_id, 1).unwrap();
    assert_eq!(key.key_type, KeyType::PublicKeyEncryption);
}

#[test]
fn types_are_registered_once() {
    for message_type in [MessageType::ADD_KEY, MessageType::REVOKE_KEY, SET_FLAG] {
        let result = Registry::new()
            .register(SET_FLAG, Visibility::Public)
            .unwrap()
            .register(message_type, Visibility::Private);
        assert_eq!(
            result.unwrap_err(),
            RegistryError::AlreadyRegistered(message_type)
        );
    }
}

/// The server serves an Ed25519 key under the id of a valid ML-DSA-44 key.
#[test]
fn algorithm_downgrade() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 0);
    let weak = SigningKey::make(SignatureAlgorithm::Ed25519);
    let weak = with_key_id(&weak, world.keys[0].id.clone().into());
    let honest = world.server.links.clone();
    let forged = wire::forge(&honest, SET_FLAG.0, PUBLIC, vec![], &weak);
    let links = [honest, vec![forged]].concat();

    world.server.keys.push(weak.to_verifying_key());
    assert_rejected(&world, &links, VerifyErrorReason::InvalidSignature);
    world.server.keys.remove(0);
    let error = world
        .verify_links(&links, &Request::Full, OWNER, None)
        .unwrap_err();
    assert_eq!(error.reason, VerifyErrorReason::UnknownKey);
}

/// The server changes the id of a served public key. The log names the id, so the result is the
/// same.
#[test]
fn renamed_public_key() {
    let store = KeyStore::default();
    let mut world = World::new(&store, 0);
    let honest = world.verify(&Request::Full, OWNER, None).unwrap();

    let renamed = with_key_id(&world.keys[0].key, [7; 16]);
    world.server.keys = vec![renamed.to_verifying_key()];
    let read = world.verify(&Request::Full, OWNER, None).unwrap();
    assert_eq!(read, honest);
}
