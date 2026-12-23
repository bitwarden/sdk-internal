//! The Bitwarden suite, with real keys.

#![allow(clippy::unwrap_used)]

#[path = "common/slots.rs"]
mod slots;

use std::sync::{Arc, Mutex};

use bitwarden_crypto::{
    CoseKeyThumbprintExt, CoseSerializable, CoseSign1Bytes, KeyStore, PrivateKey,
    PublicKeyEncryptionAlgorithm, SignatureAlgorithm, SignedObject, SigningKey, SigningNamespace,
    VerifyingKey,
};
use bitwarden_trust_log::{
    ActorId, ActorKind, Anchor, AppendError, Bitwarden, ContextKey, EncodedLink, KeyAlgorithm,
    KeyScope, KeyType, Message, MessageType, Registry, Replay, SignError, Signer, StoreKey,
    TrustLog, Verifier, VerifyError, VerifyErrorReason, Visibility,
    central::{
        AuditStorageError, Auditor, AuditorState, AuditorStorage, CentralLog, LogId, Progress,
        Quorum, QuorumError, SignedEpoch,
    },
    encryption_key,
    protocol::{InvalidSignatureError, Purpose, Suite},
    signature_key,
    sync::{
        Assurance, CentralPolicy, Draft, FetchRequest, Fetched, Reader, RemoteError, ServedLog,
        StorageError, StorageRepository, StoredLog, Submission, SubmitOutcome, SyncEngine,
        SyncError, SyncRemote, entry_key, entry_value,
    },
};
use chrono::{TimeDelta, Utc};
use ciborium::Value;
use serde_bytes::ByteArray;
use slots::{SimIds, SimSigningKey};
use uuid::Uuid;

const USER_KEY: SimSigningKey = SimSigningKey::Account(0);
const MISSING_KEY: SimSigningKey = SimSigningKey::Account(9);
const AUDITOR_KEYS: [SimSigningKey; 3] = [
    SimSigningKey::Account(1),
    SimSigningKey::Account(2),
    SimSigningKey::Account(3),
];

const SET_FLAG: MessageType = MessageType(1000);
const LOG_ID: LogId = LogId::from_bytes([1; 16]);
/// The label of the key id in a COSE_Key.
/// Ref: <https://www.rfc-editor.org/rfc/rfc9052#section-7.1>
const COSE_KEY_ID_LABEL: i64 = 2;
/// Every seventh byte is corrupted in turn.
const CORRUPTED_BYTE_STEP: usize = 7;
const DIGEST: [u8; 32] = [7; 32];
const OTHER_DIGEST: [u8; 32] = [8; 32];
const ACTOR: ActorId = ActorId {
    kind: ActorKind::User,
    id: Uuid::from_u128(1),
};

fn add_key(
    store: &KeyStore<SimIds>,
    slot: SimSigningKey,
    algorithm: SignatureAlgorithm,
) -> VerifyingKey {
    let mut ctx = store.context_mut();
    let key = ctx.make_signing_key(algorithm);
    ctx.persist_signing_key(key, slot).unwrap();
    ctx.get_verifying_key(slot).unwrap()
}

/// Returns a store with a key of the user.
fn store_with(algorithm: SignatureAlgorithm) -> (KeyStore<SimIds>, VerifyingKey) {
    let store = KeyStore::default();
    let key = add_key(&store, USER_KEY, algorithm);
    (store, key)
}

fn registry() -> Registry {
    Registry::new()
        .register(SET_FLAG, Visibility::Private)
        .unwrap()
}

fn message() -> Message {
    Message::Application {
        message_type: SET_FLAG,
        body: vec![1],
    }
}

fn verify(links: &[EncodedLink], key: VerifyingKey) -> Result<TrustLog, VerifyError> {
    Verifier {
        actor: ACTOR,
        registry: &registry(),
        keys: &[key],
        entitlement: Visibility::Private,
        pin: None,
        anchor: Anchor::FirstContact,
    }
    .verify(links, Replay::Full)
}

#[test]
fn both_views_sign_links() {
    let (store, key) = store_with(SignatureAlgorithm::MlDsa44);
    let now = Utc::now();

    let (mut log, genesis) = {
        let ctx = store.context();
        TrustLog::create(ACTOR, &ContextKey::new(&ctx, USER_KEY), now).unwrap()
    };
    let signer = StoreKey::new(&store, USER_KEY);
    let link = log.append(message(), &signer, now, &registry()).unwrap();

    assert_eq!(verify(&[genesis, link], key).unwrap(), log);
}

#[test]
fn signatures_have_one_purpose() {
    let (store, key) = store_with(SignatureAlgorithm::MlDsa44);
    let signer = StoreKey::new(&store, USER_KEY);
    let (link, epoch) = (Purpose::TrustLogLink, Purpose::CentralLogEpoch);

    for (purpose, other) in [(link, epoch), (epoch, link)] {
        let signature = signer.sign(purpose, &DIGEST).unwrap();

        assert_eq!(
            Bitwarden::verify(&key, &signature, purpose, &DIGEST),
            Ok(())
        );
        assert_eq!(
            Bitwarden::verify(&key, &signature, other, &DIGEST),
            Err(InvalidSignatureError)
        );
    }
}

#[test]
fn other_namespaces_are_refused() {
    let key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let verifying_key = key.to_verifying_key();

    for namespace in [
        SigningNamespace::SignedPublicKey,
        SigningNamespace::SecurityState,
    ] {
        let signature = key.sign(&ByteArray::new(DIGEST), &namespace).unwrap();

        for purpose in [Purpose::TrustLogLink, Purpose::CentralLogEpoch] {
            assert_eq!(
                Bitwarden::verify(&verifying_key, &signature, purpose, &DIGEST),
                Err(InvalidSignatureError)
            );
        }
    }
}

/// Flips one bit in every part of an encoded signature.
#[test]
fn corrupted_signature_fails() {
    let (store, key) = store_with(SignatureAlgorithm::MlDsa44);
    let purpose = Purpose::TrustLogLink;
    let signature = StoreKey::new(&store, USER_KEY)
        .sign(purpose, &DIGEST)
        .unwrap();
    let encoded = signature.to_cose();

    let mut decoded = 0;
    for position in (0..encoded.as_ref().len()).step_by(CORRUPTED_BYTE_STEP) {
        let mut bytes = encoded.as_ref().to_vec();
        bytes[position] ^= 1;
        let Ok(corrupted) = SignedObject::from_cose(&CoseSign1Bytes::from(bytes)) else {
            continue;
        };

        decoded += 1;
        assert_eq!(
            Bitwarden::verify(&key, &corrupted, purpose, &DIGEST),
            Err(InvalidSignatureError),
            "byte {position}"
        );
    }
    assert!(decoded > 0);
}

/// Returns the encoded public key with another key id.
fn with_key_id(key: &VerifyingKey, key_id: &[u8]) -> VerifyingKey {
    let mut cose_key: Value = ciborium::from_reader(key.to_cose().as_ref()).unwrap();
    for (label, value) in cose_key.as_map_mut().unwrap() {
        if *label == Value::from(COSE_KEY_ID_LABEL) {
            *value = Value::Bytes(key_id.to_vec());
        }
    }

    let mut bytes = Vec::new();
    ciborium::into_writer(&cose_key, &mut bytes).unwrap();
    Bitwarden::decode_key(&bytes).unwrap()
}

/// The server serves the public key under another id.
#[test]
fn renamed_key_still_verifies() {
    let (store, key) = store_with(SignatureAlgorithm::MlDsa44);
    let (log, link) =
        TrustLog::create(ACTOR, &StoreKey::new(&store, USER_KEY), Utc::now()).unwrap();

    let renamed = with_key_id(&key, &[7; 16]);
    assert_eq!(verify(&[link], renamed).unwrap(), log);
}

/// The server serves an Ed25519 key under the id of the ML-DSA-44 key.
#[test]
fn downgraded_key_is_ignored() {
    let (store, key) = store_with(SignatureAlgorithm::MlDsa44);
    let (log, link) =
        TrustLog::create(ACTOR, &StoreKey::new(&store, USER_KEY), Utc::now()).unwrap();
    let key_id = signature_key(&key, KeyScope::Default).unwrap().key_id;

    let weak = SigningKey::make(SignatureAlgorithm::Ed25519).to_verifying_key();
    let weak = with_key_id(&weak, key_id.as_bytes());
    assert_eq!(
        verify(std::slice::from_ref(&link), weak)
            .unwrap_err()
            .reason,
        VerifyErrorReason::UnknownKey
    );
    assert_eq!(verify(&[link], key).unwrap(), log);
}

#[test]
fn signatures_cover_the_digest() {
    let (store, key) = store_with(SignatureAlgorithm::MlDsa44);
    let purpose = Purpose::TrustLogLink;
    let signature = StoreKey::new(&store, USER_KEY)
        .sign(purpose, &DIGEST)
        .unwrap();

    assert_eq!(
        Bitwarden::verify(&key, &signature, purpose, &OTHER_DIGEST),
        Err(InvalidSignatureError)
    );
}

#[test]
fn ed25519_keys_are_refused() {
    let (store, key) = store_with(SignatureAlgorithm::Ed25519);

    let created = TrustLog::create(ACTOR, &StoreKey::new(&store, USER_KEY), Utc::now());
    assert!(matches!(created, Err(AppendError::UnsupportedKey)));
    assert!(matches!(
        signature_key(&key, KeyScope::Default),
        Err(AppendError::UnsupportedKey)
    ));
    assert_eq!(
        Quorum::new(vec![key], 0).unwrap_err(),
        QuorumError::UnsupportedKey
    );
}

#[test]
fn missing_key_cannot_sign() {
    let store = KeyStore::<SimIds>::default();
    let now = Utc::now();
    let from_store = TrustLog::create(ACTOR, &StoreKey::new(&store, MISSING_KEY), now);
    assert!(matches!(from_store, Err(AppendError::Sign(_))));

    let ctx = store.context();
    let from_context = TrustLog::create(ACTOR, &ContextKey::new(&ctx, MISSING_KEY), now);
    assert!(matches!(from_context, Err(AppendError::Sign(_))));
}

/// The numbers are part of the format of `add_key` messages.
#[test]
fn algorithm_numbers() {
    assert_eq!(Bitwarden::ML_DSA, KeyAlgorithm(0));
    assert_eq!(Bitwarden::RSA, KeyAlgorithm(1));
}

#[test]
fn rsa_encryption_key() {
    let key = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1).to_public_key();
    let key_id = bitwarden_crypto::KeyId::make();
    let body = encryption_key(key_id.clone(), &key, KeyScope::InviteLink).unwrap();

    assert_eq!(body.key_id.as_bytes(), key_id.as_slice());
    assert_eq!(
        body.thumbprint.as_bytes(),
        key.thumbprint().unwrap().as_bytes()
    );
    assert_eq!(body.key_type, KeyType::PublicKeyEncryption);
    assert_eq!(body.algorithm, Bitwarden::RSA);
    assert_eq!(body.scope, KeyScope::InviteLink);

    let (store, verifying_key) = store_with(SignatureAlgorithm::MlDsa44);
    let signer = StoreKey::new(&store, USER_KEY);
    let now = Utc::now();
    let (mut log, genesis) = TrustLog::create(ACTOR, &signer, now).unwrap();
    let link = log
        .append(Message::AddKey(body), &signer, now, &registry())
        .unwrap();
    assert_eq!(verify(&[genesis, link], verifying_key).unwrap(), log);
}

#[derive(Clone, Default)]
struct Memory<T>(Arc<Mutex<T>>);

#[async_trait::async_trait]
impl AuditorStorage for Memory<Option<AuditorState>> {
    async fn load(&self) -> Result<Option<AuditorState>, AuditStorageError> {
        Ok(*self.0.lock().unwrap())
    }

    async fn replace(
        &self,
        previous: Option<&AuditorState>,
        state: &AuditorState,
    ) -> Result<(), AuditStorageError> {
        let mut stored = self.0.lock().unwrap();
        if stored.as_ref() != previous {
            return Err(AuditStorageError::new("changed"));
        }

        *stored = Some(*state);
        Ok(())
    }
}

#[async_trait::async_trait]
impl StorageRepository<Bitwarden> for Memory<Option<StoredLog>> {
    async fn load(&self, _: ActorId) -> Result<Option<StoredLog>, StorageError> {
        Ok(self.0.lock().unwrap().clone())
    }

    async fn save(&self, _: ActorId, log: &StoredLog) -> Result<(), StorageError> {
        *self.0.lock().unwrap() = Some(log.clone());
        Ok(())
    }
}

/// The server, with the log of one user.
#[derive(Clone)]
struct Server {
    log: ServedLog,
    central: CentralLog,
}

#[async_trait::async_trait]
impl SyncRemote<Bitwarden> for Memory<Server> {
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, RemoteError> {
        let server = self.0.lock().unwrap();
        let keys: Vec<_> = (0..=server.log.links.len() as u64)
            .map(|sequence| entry_key(request.actor, sequence))
            .collect();

        Ok(Fetched {
            log: server.log.clone(),
            proof: server.central.prove(&keys),
        })
    }

    async fn submit(
        &self,
        _: ActorId,
        submission: &Submission,
    ) -> Result<SubmitOutcome, RemoteError> {
        let log = &mut self.0.lock().unwrap().log;
        log.links.push(submission.link.clone());
        log.keys.extend(submission.new_key.clone());
        Ok(SubmitOutcome::Accepted)
    }
}

/// Returns a server with an empty log, and the policy of its clients.
fn server(auditors: Vec<VerifyingKey>) -> (Memory<Server>, CentralPolicy) {
    let quorum = Quorum::new(auditors, 0).unwrap();
    let server = Server {
        log: ServedLog::default(),
        central: CentralLog::new(LOG_ID, quorum.clone()),
    };
    let policy = CentralPolicy {
        log_id: LOG_ID,
        quorum,
        max_age: TimeDelta::hours(3),
        max_delay: TimeDelta::hours(3),
    };
    (Memory(Arc::new(Mutex::new(server))), policy)
}

#[tokio::test]
async fn log_is_proven() {
    let (store, _) = store_with(SignatureAlgorithm::MlDsa44);
    let auditors = AUDITOR_KEYS.map(|slot| add_key(&store, slot, SignatureAlgorithm::MlDsa44));
    let (server, policy) = server(auditors.into());
    let storage = Memory::<Option<StoredLog>>::default();
    let engine =
        SyncEngine::new(server.clone(), storage, registry()).with_central_log(policy.clone());
    let signer = StoreKey::new(&store, USER_KEY);

    let draft = Draft::Message {
        message: message(),
        new_key: None,
    };
    let created = engine.append(ACTOR, Draft::Genesis, &signer).await.unwrap();
    let appended = engine.append(ACTOR, draft, &signer).await.unwrap();

    let proposal = {
        let central = &mut server.0.lock().unwrap().central;
        for head in [created.log.head(), appended.log.head()] {
            let key = entry_key(ACTOR, head.sequence);
            central.insert(key, entry_value(head.hash)).unwrap();
        }
        central.propose(Utc::now()).clone()
    };
    let mut progress = None;
    for slot in AUDITOR_KEYS.into_iter().take(policy.quorum.threshold()) {
        let auditor = Auditor::new(LOG_ID, Memory::<Option<AuditorState>>::default());
        let signature = auditor
            .audit(
                std::slice::from_ref(&proposal),
                Utc::now(),
                &StoreKey::new(&store, slot),
            )
            .await
            .unwrap();
        let central = &mut server.0.lock().unwrap().central;
        progress = Some(central.add_signature(signature).unwrap());
    }
    assert_eq!(progress, Some(Progress::Published));

    let reader = Reader {
        replay: Replay::Full,
        entitlement: Visibility::Private,
    };
    let synced = engine
        .pull(ACTOR, reader, Anchor::FirstContact)
        .await
        .unwrap();
    assert_eq!(synced.log.unwrap().head(), appended.log.head());
    assert!(matches!(
        synced.assurance,
        Assurance::Proven { links: 2, .. }
    ));
}

/// A slot whose key is replaced after its public key is read.
struct ReplacedKey {
    before: SigningKey,
    after: SigningKey,
}

impl Signer<Bitwarden> for ReplacedKey {
    fn verifying_key(&self) -> Result<VerifyingKey, SignError> {
        Ok(self.before.to_verifying_key())
    }

    fn sign(&self, purpose: Purpose, digest: &[u8; 32]) -> Result<SignedObject, SignError> {
        let store = KeyStore::<SimIds>::default();
        let mut ctx = store.context_mut();
        let key = ctx.add_local_signing_key(self.after.clone());
        ContextKey::new(&ctx, key).sign(purpose, digest)
    }
}

impl ReplacedKey {
    fn new(before: SigningKey) -> Self {
        Self {
            before,
            after: SigningKey::make(SignatureAlgorithm::MlDsa44),
        }
    }
}

#[test]
fn replaced_key_cannot_append() {
    let before = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let store = KeyStore::<SimIds>::default();
    let mut ctx = store.context_mut();
    let slot = ctx.add_local_signing_key(before.clone());
    let signer = ReplacedKey::new(before);
    let now = Utc::now();

    let created = TrustLog::create(ACTOR, &signer, now);
    assert!(matches!(created, Err(AppendError::SignerNotValid)));

    let (mut log, _) = TrustLog::create(ACTOR, &ContextKey::new(&ctx, slot), now).unwrap();
    let unchanged = log.clone();
    let appended = log.append(message(), &signer, now, &registry());
    assert!(matches!(appended, Err(AppendError::SignerNotValid)));
    assert_eq!(log, unchanged);
}

#[tokio::test]
async fn replaced_key_is_noticed() {
    let before = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let (server, _) = server(vec![before.to_verifying_key()]);
    let storage = Memory::<Option<StoredLog>>::default();
    let engine = SyncEngine::new(server.clone(), storage.clone(), registry());

    let signer = ReplacedKey::new(before);
    let error = engine
        .append(ACTOR, Draft::Genesis, &signer)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        SyncError::Append(AppendError::SignerNotValid)
    ));
    assert!(server.0.lock().unwrap().log.links.is_empty());
    let stored = storage.0.lock().unwrap();
    assert!(stored.as_ref().is_none_or(|log| log.pending.is_none()));
}

/// ML-DSA signatures are randomized, so an auditor can make several for one epoch.
#[test]
fn counts_each_auditor_once() {
    let store = KeyStore::<SimIds>::default();
    let keys = AUDITOR_KEYS.map(|slot| add_key(&store, slot, SignatureAlgorithm::MlDsa44));
    let quorum = Quorum::new(keys.into(), 0).unwrap();
    let epoch = CentralLog::new(LOG_ID, quorum.clone())
        .propose(Utc::now())
        .epoch;
    let sign = |slot| {
        StoreKey::new(&store, slot)
            .sign(
                Purpose::CentralLogEpoch,
                epoch.hash::<Bitwarden>().as_bytes(),
            )
            .unwrap()
    };
    let is_met = |signatures| quorum.is_met(&SignedEpoch { epoch, signatures });

    let [first, second, _] = AUDITOR_KEYS;
    let twice = vec![sign(first), sign(first)];
    assert_ne!(twice[0], twice[1]);
    assert!(!is_met(twice));
    assert!(is_met(vec![sign(first), sign(second)]));
}
