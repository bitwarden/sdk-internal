//! Logs the events of a full and a sparse replay.
//!
//! Run with `cargo run -p bitwarden-trust-log --example replay`.

#![allow(clippy::unwrap_used)]

#[path = "../tests/common/slots.rs"]
mod slots;

use std::collections::BTreeSet;

use bitwarden_crypto::{KeyStore, SignatureAlgorithm, SigningKey};
use bitwarden_trust_log::{
    ActorId, ActorKind, Anchor, ContextKey, KeyScope, Message, MessageType, Registry, Replay,
    RevocationReason, RevokeKeyBody, TrustLog, Verifier, Visibility, signature_key,
};
use chrono::Utc;
use slots::SimIds;
use tracing_subscriber::filter::LevelFilter;
use uuid::Uuid;

const ADD_MEMBER: MessageType = MessageType(1000);

fn main() {
    tracing_subscriber::fmt()
        .with_max_level(LevelFilter::TRACE)
        .without_time()
        .with_target(false)
        .init();

    let store = KeyStore::<SimIds>::default();
    let mut ctx = store.context_mut();
    let registry = Registry::new()
        .register(ADD_MEMBER, Visibility::Privileged)
        .unwrap();
    let actor = ActorId {
        kind: ActorKind::Organization,
        id: Uuid::from_u128(1),
    };

    let keys = [(); 2].map(|_| SigningKey::make(SignatureAlgorithm::MlDsa44));
    let public_keys = keys.each_ref().map(|key| key.to_verifying_key());
    let keys = keys.map(|key| ctx.add_local_signing_key(key));
    let [first, second] = keys.map(|key| ContextKey::new(&ctx, key));

    let (mut log, genesis) = TrustLog::create(actor, &first, Utc::now()).unwrap();
    let add_member = Message::Application {
        message_type: ADD_MEMBER,
        body: vec![0; 48],
    };
    let add_key = Message::AddKey(signature_key(&public_keys[1], KeyScope::Default).unwrap());
    let revoke_key = Message::RevokeKey(RevokeKeyBody {
        key_id: log.keys()[0].key_id,
        reason: RevocationReason::Rotation,
    });

    let mut links = vec![genesis];
    for (message, signer) in [
        (add_member, &first),
        (add_key, &first),
        (revoke_key, &second),
    ] {
        let link = log.append(message, signer, Utc::now(), &registry);
        links.push(link.unwrap());
    }

    let verifier = Verifier {
        actor,
        registry: &registry,
        keys: &public_keys,
        entitlement: Visibility::Private,
        pin: None,
        anchor: Anchor::FirstContact,
    };
    let sparse = Replay::Sparse {
        types: BTreeSet::new(),
    };
    for replay in [Replay::Full, sparse] {
        verifier.verify(&links, replay).unwrap();
    }

    links.remove(1);
    verifier.verify(&links, Replay::Full).unwrap_err();
}
