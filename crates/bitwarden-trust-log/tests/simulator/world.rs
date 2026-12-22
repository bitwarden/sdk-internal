//! An actor with several devices, its server-side log, and the reference model.

use std::collections::BTreeSet;

use bitwarden_crypto::{
    CoseKeyThumbprint, KeyId, KeyStore, KeyStoreContext, SignatureAlgorithm, SigningKey,
    VerifyingKey,
};
use bitwarden_trust_log::{
    ActorId, ActorKind, AddKeyBody, AppendError, KeyAlgorithm, KeyScope, KeyType, Message,
    MessageType, Pin, Registry, Replay, RevocationReason, RevokeKeyBody, TrustLog, Verifier,
    VerifyError, Visibility,
};
use chrono::{DateTime, Utc};
use rand::{RngExt, SeedableRng, seq::IndexedRandom};
use rand_chacha::ChaCha8Rng;
use uuid::Uuid;

use crate::{
    common::{SimIds, SimSigningKey},
    model::Model,
    server::{Request, Server},
};

pub const SET_FLAG: MessageType = MessageType(1000);
pub const ADD_MEMBER: MessageType = MessageType(1001);
pub const PRIVATE_NOTE: MessageType = MessageType(1002);
pub const APPLICATION_TYPES: [MessageType; 3] = [SET_FLAG, ADD_MEMBER, PRIVATE_NOTE];

pub const ENTITLEMENTS: [Visibility; 3] = [
    Visibility::Public,
    Visibility::Privileged,
    Visibility::Private,
];

const DEVICES: usize = 2;

pub fn registered_visibility(message_type: MessageType) -> Visibility {
    match message_type {
        ADD_MEMBER => Visibility::Privileged,
        PRIVATE_NOTE => Visibility::Private,
        _ => Visibility::Public,
    }
}

pub fn registry() -> Registry {
    APPLICATION_TYPES
        .into_iter()
        .fold(Registry::new(), |registry, message_type| {
            registry
                .register(message_type, registered_visibility(message_type))
                .unwrap()
        })
}

/// A signature key held by the actor.
pub struct HeldKey {
    pub id: KeyId,
    pub slot: SimSigningKey,
    pub key: SigningKey,
    pub scope: KeyScope,
}

/// What an actor does next. `Invalid` actions must be refused.
#[derive(Debug, Clone, Copy)]
enum Action {
    Application,
    AddSignatureKey,
    AddInviteKey,
    AddEncryptionKey,
    RevokeOther,
    InvalidRevokeSelf,
    InvalidRevokedSigner,
    InvalidReAdd,
}

pub struct World<'a> {
    pub ctx: KeyStoreContext<'a, SimIds>,
    pub rng: ChaCha8Rng,
    pub registry: Registry,
    pub actor: ActorId,
    pub server: Server,
    pub model: Model,
    pub keys: Vec<HeldKey>,
    devices: Vec<TrustLog>,
}

pub fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_700_000_000, 0).unwrap()
}

impl<'a> World<'a> {
    pub fn new(store: &'a KeyStore<SimIds>, seed: u64) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let mut ctx = store.context_mut();
        let actor = ActorId {
            kind: ActorKind::User,
            id: Uuid::from_bytes(rng.random()),
        };

        let first = make_key(&mut ctx, KeyScope::Default);
        let (log, link) = TrustLog::create(actor, first.slot, now(), &ctx).unwrap();

        Self {
            rng,
            registry: registry(),
            actor,
            server: Server {
                links: vec![link],
                keys: vec![first.key.to_verifying_key()],
            },
            model: Model {
                history: vec![log.messages()[0].1.clone()],
            },
            keys: vec![first],
            devices: vec![log; DEVICES],
            ctx,
        }
    }

    /// Creates a world with a random history of `length` accepted messages.
    pub fn with_history(store: &'a KeyStore<SimIds>, seed: u64, length: usize) -> Self {
        let mut world = Self::new(store, seed);
        while world.model.history.len() < length {
            world.step();
        }
        world
    }

    pub fn verify(
        &self,
        request: &Request,
        entitlement: Visibility,
        pin: Option<Pin>,
    ) -> Result<TrustLog, VerifyError> {
        self.verify_links(
            &self.server.serve(request, entitlement),
            request,
            entitlement,
            pin,
        )
    }

    pub fn verify_links(
        &self,
        links: &[bitwarden_trust_log::EncodedLink],
        request: &Request,
        entitlement: Visibility,
        pin: Option<Pin>,
    ) -> Result<TrustLog, VerifyError> {
        let replay = match request {
            Request::Full => Replay::Full,
            Request::Sparse(types) => Replay::Sparse {
                types: types.clone(),
            },
        };

        Verifier {
            actor: self.actor,
            registry: &self.registry,
            keys: &self.server.keys,
            entitlement,
            pin,
        }
        .verify(links, replay)
    }

    pub fn random_request(&mut self) -> Request {
        if self.rng.random_bool(0.5) {
            return Request::Full;
        }

        let types: BTreeSet<MessageType> = APPLICATION_TYPES
            .into_iter()
            .filter(|_| self.rng.random_bool(0.5))
            .collect();
        Request::Sparse(types)
    }

    /// Signature keys that may sign the next link.
    pub fn valid_signers(&self) -> Vec<&HeldKey> {
        let head = self.model.history.len() - 1;

        self.keys
            .iter()
            .filter(|key| key.scope == KeyScope::Default && self.model.is_valid_at(&key.id, head))
            .collect()
    }

    pub fn revoked_signers(&self) -> Vec<&HeldKey> {
        let head = self.model.history.len() - 1;

        self.keys
            .iter()
            .filter(|key| key.scope == KeyScope::Default && !self.model.is_valid_at(&key.id, head))
            .collect()
    }

    /// Syncs a random device from its own last head, and performs a random action on it.
    pub fn step(&mut self) {
        let device = self.rng.random_range(0..DEVICES);
        let request = self.random_request();
        let pin = self.devices[device].head();
        self.devices[device] = self
            .verify(&request, Visibility::Private, Some(pin))
            .unwrap();

        let action = *[
            Action::Application,
            Action::Application,
            Action::Application,
            Action::Application,
            Action::AddSignatureKey,
            Action::AddInviteKey,
            Action::AddEncryptionKey,
            Action::RevokeOther,
            Action::RevokeOther,
            Action::InvalidRevokeSelf,
            Action::InvalidRevokedSigner,
            Action::InvalidReAdd,
        ]
        .choose(&mut self.rng)
        .unwrap();
        self.perform(device, action);
    }

    fn perform(&mut self, device: usize, action: Action) {
        let signer_index = self.rng.random_range(0..self.valid_signers().len());
        let (signer, signer_id) = {
            let key = self.valid_signers()[signer_index];
            (key.slot, key.id.clone())
        };

        match action {
            Action::Application => {
                let message = self.random_application_message();
                self.append(device, message, signer).unwrap();
            }
            Action::AddSignatureKey => self.add_signature_key(device, KeyScope::Default, signer),
            Action::AddInviteKey => self.add_signature_key(device, KeyScope::InviteLink, signer),
            Action::AddEncryptionKey => {
                let message = Message::AddKey(AddKeyBody {
                    key_id: KeyId::from(self.rng.random::<[u8; 16]>()),
                    thumbprint: CoseKeyThumbprint::from_bytes(self.rng.random()),
                    key_type: KeyType::PublicKeyEncryption,
                    algorithm: KeyAlgorithm::Rsa,
                    scope: KeyScope::Default,
                });
                self.append(device, message, signer).unwrap();
            }
            Action::RevokeOther => {
                let head = self.model.history.len() - 1;
                let revocable: Vec<KeyId> = self.devices[device]
                    .keys()
                    .iter()
                    .map(|key| key.key_id.clone())
                    .filter(|id| *id != signer_id && self.model.is_valid_at(id, head))
                    .collect();
                let Some(key_id) = revocable.choose(&mut self.rng).cloned() else {
                    return;
                };

                let reason = *[RevocationReason::Rotation, RevocationReason::Compromise]
                    .choose(&mut self.rng)
                    .unwrap();
                let message = Message::RevokeKey(RevokeKeyBody { key_id, reason });
                self.append(device, message, signer).unwrap();
            }
            Action::InvalidRevokeSelf => {
                let result = self.append(device, revoke(signer_id), signer);
                assert!(matches!(result, Err(AppendError::SelfRevocation)));
            }
            Action::InvalidRevokedSigner => {
                let Some(revoked) = self.revoked_signers().first().map(|key| key.slot) else {
                    return;
                };

                let message = self.random_application_message();
                let result = self.append(device, message, revoked);
                assert!(matches!(result, Err(AppendError::SignerNotValid)));
            }
            Action::InvalidReAdd => {
                let existing = self.model.history[0].clone();
                let result = self.append(device, existing, signer);
                assert!(matches!(result, Err(AppendError::KeyExists)));
            }
        }
    }

    fn add_signature_key(&mut self, device: usize, scope: KeyScope, signer: SimSigningKey) {
        let key = make_key(&mut self.ctx, scope);
        let verifying_key = key.key.to_verifying_key();
        let body = AddKeyBody::signature_key(&verifying_key, scope).unwrap();

        self.append(device, Message::AddKey(body), signer).unwrap();
        self.server.keys.push(verifying_key);
        self.keys.push(key);
    }

    pub fn random_application_message(&mut self) -> Message {
        let message_type = *APPLICATION_TYPES.choose(&mut self.rng).unwrap();
        let length = self.rng.random_range(0..64);

        Message::Application {
            message_type,
            body: (0..length).map(|_| self.rng.random()).collect(),
        }
    }

    /// Appends on one device. Uploads the link and extends the model if it was accepted.
    pub fn append(
        &mut self,
        device: usize,
        message: Message,
        signer: SimSigningKey,
    ) -> Result<(), AppendError> {
        let before = self.devices[device].clone();
        let result =
            self.devices[device].append(message.clone(), signer, now(), &self.registry, &self.ctx);

        match result {
            Ok(link) => {
                self.server.links.push(link);
                self.model.history.push(message);
                Ok(())
            }
            Err(error) => {
                assert_eq!(
                    self.devices[device], before,
                    "A refused append has no effect"
                );
                Err(error)
            }
        }
    }
}

pub fn revoke(key_id: KeyId) -> Message {
    Message::RevokeKey(RevokeKeyBody {
        key_id,
        reason: RevocationReason::Rotation,
    })
}

fn make_key(ctx: &mut KeyStoreContext<'_, SimIds>, scope: KeyScope) -> HeldKey {
    let key = SigningKey::make(SignatureAlgorithm::MlDsa44);

    HeldKey {
        id: key_id(&key.to_verifying_key()),
        slot: ctx.add_local_signing_key(key.clone()),
        key,
        scope,
    }
}

fn key_id(key: &VerifyingKey) -> KeyId {
    AddKeyBody::signature_key(key, KeyScope::Default)
        .unwrap()
        .key_id
}
