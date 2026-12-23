//! Runs the sync engine against a mock API and an in-memory repository.

#![allow(clippy::unwrap_used)]

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

use bitwarden_core::{Client, ClientSettings, client::FromClientPart};
use bitwarden_crypto::{CoseSerializable, KeyStore, SignatureAlgorithm, key_slot_ids};
use bitwarden_encoding::B64;
use bitwarden_state::repository::Repository;
use bitwarden_test::MemoryRepository;
use bitwarden_trust_log::{
    ActorId, ActorKind, Anchor, Message, MessageType, Registry, Replay, StoreKey, Visibility,
    central::{
        AuditStorageError, Auditor, AuditorState, AuditorStorage, CentralLog, EpochProof, LogId,
        Quorum,
    },
    sync::{
        Assurance, CentralPolicy, Draft, Outbox, Reader, SessionError, SyncEngine, SyncError,
        UnprovenReason, entry_key, entry_value,
    },
};
use bitwarden_trust_log_sync::{HttpRemote, SdkStorage, TrustLogRecord};
use chrono::{TimeDelta, Utc};
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers::any};

const LOG_PATH: &str = "/trust-logs/organization/00000000-0000-0000-0000-000000000001";
const RECORD_KEY: &str = "organization:00000000-0000-0000-0000-000000000001";
const SET_FLAG: MessageType = MessageType(1000);
const LOG_ID: LogId = LogId::from_bytes([1; 16]);
const ACTOR: ActorId = ActorId {
    kind: ActorKind::Organization,
    id: Uuid::from_u128(1),
};

key_slot_ids! {
    #[symmetric]
    pub enum TestSymmetricKey {
        #[local]
        Local(LocalId),
    }

    #[private]
    pub enum TestPrivateKey {
        #[local]
        Local(LocalId),
    }

    #[signing]
    pub enum TestSigningKey {
        Account,
        Auditor,
        #[local]
        Local(LocalId),
    }

    pub TestIds => TestSymmetricKey, TestPrivateKey, TestSigningKey;
}

#[derive(Default)]
struct Api {
    links: Vec<Value>,
    keys: Vec<Value>,
    proof: Option<Value>,
    /// The status of the next uploads. The link is stored if there is none.
    refusal: Option<u16>,
    requests: Vec<String>,
    uploads: Vec<Value>,
}

/// Stores uploaded links, and serves all of them whatever types are requested.
#[derive(Clone, Default)]
struct MockApi(Arc<Mutex<Api>>);

impl Respond for MockApi {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let mut api = self.0.lock().unwrap();
        let query = request.url.query().map(|query| format!("?{query}"));
        api.requests.push(format!(
            "{} {}{}",
            request.method,
            request.url.path(),
            query.unwrap_or_default()
        ));

        if request.method == "GET" {
            let mut body = json!({ "links": api.links, "verifyingKeys": api.keys });
            if let Some(proof) = &api.proof {
                body["proof"] = proof.clone();
            }
            return ResponseTemplate::new(200).set_body_json(body);
        }

        let mut link: Value = request.body_json().unwrap();
        api.uploads.push(link.clone());
        if let Some(status) = api.refusal {
            return ResponseTemplate::new(status);
        }

        let key = link.as_object_mut().unwrap().remove("verifyingKey");
        api.keys.extend(key);
        api.links.push(link);
        ResponseTemplate::new(204)
    }
}

struct Setup {
    engine: SyncEngine<HttpRemote, SdkStorage>,
    api: MockApi,
    repository: Arc<MemoryRepository<TrustLogRecord>>,
    keys: KeyStore<TestIds>,
    _server: MockServer,
}

impl Setup {
    async fn new() -> Self {
        let server = MockServer::start().await;
        let api = MockApi::default();
        Mock::given(any())
            .respond_with(api.clone())
            .mount(&server)
            .await;

        let client = Client::new(Some(ClientSettings {
            api_url: server.uri(),
            ..Default::default()
        }));
        let repository = Arc::new(MemoryRepository::<TrustLogRecord>::default());
        let registry = Registry::new()
            .register(SET_FLAG, Visibility::Private)
            .unwrap();
        let engine = SyncEngine::new(
            HttpRemote::new(client.get_part()),
            SdkStorage::new(repository.clone()),
            registry,
        );

        let keys = KeyStore::default();
        let mut ctx = keys.context_mut();
        let key = ctx.make_signing_key(SignatureAlgorithm::MlDsa44);
        ctx.persist_signing_key(key, TestSigningKey::Account)
            .unwrap();
        drop(ctx);

        Self {
            engine,
            api,
            repository,
            keys,
            _server: server,
        }
    }

    async fn append(&self, draft: Draft) -> Result<(), SyncError> {
        self.engine
            .append(
                ACTOR,
                draft,
                &StoreKey::new(&self.keys, TestSigningKey::Account),
            )
            .await
            .map(|_| ())
    }

    async fn pull(&self, replay: Replay) -> Outbox {
        let reader = Reader {
            replay,
            entitlement: Visibility::Private,
        };
        self.engine
            .pull(ACTOR, reader, Anchor::FirstContact)
            .await
            .unwrap()
            .outbox
    }

    fn refuse(&self, status: Option<u16>) {
        self.api.0.lock().unwrap().refusal = status;
    }

    fn take_requests(&self) -> Vec<String> {
        std::mem::take(&mut self.api.0.lock().unwrap().requests)
    }

    async fn record(&self) -> Value {
        let record = self.repository.get(RECORD_KEY.to_string()).await.unwrap();
        serde_json::to_value(record.unwrap()).unwrap()
    }
}

fn message() -> Message {
    Message::Application {
        message_type: SET_FLAG,
        body: vec![1],
    }
}

fn draft() -> Draft {
    Draft::Message {
        message: message(),
        new_key: None,
    }
}

#[tokio::test]
async fn log_round_trips() {
    let setup = Setup::new().await;
    setup.append(Draft::Genesis).await.unwrap();
    setup.append(draft()).await.unwrap();
    assert_eq!(setup.pull(Replay::Full).await, Outbox::Empty);

    let stored = setup.engine.stored(ACTOR).await.unwrap().unwrap();
    assert_eq!(stored.head().sequence, 1);
    assert_eq!(stored.messages()[1], (1, message()));
}

#[tokio::test]
async fn request_format() {
    let setup = Setup::new().await;
    setup.append(Draft::Genesis).await.unwrap();
    assert_eq!(
        setup.take_requests(),
        [
            format!("GET {LOG_PATH}?types="),
            format!("POST {LOG_PATH}/links")
        ]
    );

    setup.pull(Replay::Full).await;
    let types = BTreeSet::from([SET_FLAG, MessageType(1001)]);
    setup.pull(Replay::Sparse { types }).await;
    assert_eq!(
        setup.take_requests(),
        [
            format!("GET {LOG_PATH}"),
            format!("GET {LOG_PATH}?types=1000%2C1001")
        ]
    );

    setup.append(draft()).await.unwrap();
    let uploads = setup.api.0.lock().unwrap().uploads.clone();
    let fields = |upload: &Value| {
        let mut fields: Vec<String> = upload.as_object().unwrap().keys().cloned().collect();
        fields.sort();
        fields
    };
    assert_eq!(
        fields(&uploads[0]),
        ["inner", "outer", "signature", "verifyingKey"]
    );
    assert_eq!(fields(&uploads[1]), ["inner", "outer", "signature"]);
}

#[tokio::test]
async fn refused_uploads() {
    let setup = Setup::new().await;
    setup.append(Draft::Genesis).await.unwrap();

    for status in [400, 403, 413, 422] {
        setup.refuse(Some(status));
        let error = setup.append(draft()).await.unwrap_err();
        assert!(matches!(error, SyncError::Session(SessionError::Rejected)));
        assert_eq!(setup.record().await["pending"], Value::Null);
    }
}

/// The link stays stored for every status that does not show it was refused.
#[tokio::test]
async fn unconfirmed_uploads() {
    for status in [401, 404, 409, 429, 500, 503] {
        let setup = Setup::new().await;
        setup.append(Draft::Genesis).await.unwrap();
        setup.refuse(Some(status));
        let error = setup.append(draft()).await.unwrap_err();
        assert!(matches!(
            error,
            SyncError::Session(SessionError::Unconfirmed)
        ));

        assert_eq!(
            setup.pull(Replay::Full).await,
            Outbox::Pending(message()),
            "status {status}"
        );
        setup.refuse(None);
        assert_eq!(setup.pull(Replay::Full).await, Outbox::Published(message()));

        let uploads = setup.api.0.lock().unwrap().uploads.clone();
        assert_eq!(uploads[1], uploads[3], "The same link is sent again");
    }
}

#[tokio::test]
async fn stored_record_format() {
    let setup = Setup::new().await;
    setup.append(Draft::Genesis).await.unwrap();

    let sparse = setup.record().await;
    assert_eq!(sparse["types"], json!([]));
    assert_eq!(sparse["entitlement"], json!(2));
    assert_eq!(sparse["pin"]["sequence"], json!(0));

    setup.pull(Replay::Full).await;
    assert_eq!(setup.record().await["types"], Value::Null);

    // What a database would do.
    let json = setup.record().await.to_string();
    let record: TrustLogRecord = serde_json::from_str(&json).unwrap();
    let key = RECORD_KEY.to_string();
    let before = setup.engine.stored(ACTOR).await.unwrap();
    setup.repository.set(key, record).await.unwrap();
    assert_eq!(setup.engine.stored(ACTOR).await.unwrap(), before);
}

#[tokio::test]
async fn malformed_signature_is_an_error() {
    let setup = Setup::new().await;
    setup.append(Draft::Genesis).await.unwrap();
    setup.api.0.lock().unwrap().links[0]["signature"] = json!("AAAA");

    let error = setup.append(draft()).await.unwrap_err();
    assert!(matches!(error, SyncError::Remote(_)));
}

/// A login page behind a redirect does not mean that the link was stored.
#[tokio::test]
async fn redirected_upload_is_unconfirmed() {
    for status in [200, 302, 304, 307] {
        let setup = Setup::new().await;
        setup.append(Draft::Genesis).await.unwrap();
        setup.refuse(Some(status));
        let error = setup.append(draft()).await.unwrap_err();
        assert!(matches!(
            error,
            SyncError::Session(SessionError::Unconfirmed)
        ));

        setup.refuse(None);
        assert_eq!(setup.pull(Replay::Full).await, Outbox::Published(message()));
    }
}

#[derive(Default)]
struct AuditorMemory(Mutex<Option<AuditorState>>);

#[async_trait::async_trait]
impl AuditorStorage for AuditorMemory {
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

fn encode_proof(proof: &EpochProof) -> Value {
    let signatures = proof.epoch.signatures.iter();
    json!({
        "epoch": B64::from(proof.epoch.epoch.to_bytes()),
        "signatures": signatures
            .map(|signature| B64::from(signature.to_cose().as_ref()))
            .collect::<Vec<_>>(),
        "tree": B64::from(proof.tree.to_bytes()),
    })
}

#[tokio::test]
async fn proofs() {
    let mut setup = Setup::new().await;
    let key = {
        let mut ctx = setup.keys.context_mut();
        let key = ctx.make_signing_key(SignatureAlgorithm::MlDsa44);
        ctx.persist_signing_key(key, TestSigningKey::Auditor)
            .unwrap();
        ctx.get_verifying_key(TestSigningKey::Auditor).unwrap()
    };
    let quorum = Quorum::new(vec![key], 0).unwrap();
    setup.engine = setup.engine.with_central_log(CentralPolicy {
        log_id: LOG_ID,
        quorum: quorum.clone(),
        max_age: TimeDelta::hours(1),
        max_delay: TimeDelta::hours(1),
    });
    setup.append(Draft::Genesis).await.unwrap();
    let head = setup.engine.stored(ACTOR).await.unwrap().unwrap().head();

    let mut log = CentralLog::new(LOG_ID, quorum);
    log.insert(entry_key(ACTOR, 0), entry_value(head.hash))
        .unwrap();
    let proposal = log.propose(Utc::now()).clone();
    let signature = Auditor::new(LOG_ID, AuditorMemory::default())
        .audit(
            &[proposal],
            Utc::now(),
            &StoreKey::new(&setup.keys, TestSigningKey::Auditor),
        )
        .await
        .unwrap();
    log.add_signature(signature).unwrap();
    let proof = log.prove(&[entry_key(ACTOR, 0), entry_key(ACTOR, 1)]);
    let proof = encode_proof(&proof.unwrap());

    let pull = async || {
        let reader = Reader {
            replay: Replay::Full,
            entitlement: Visibility::Private,
        };
        setup
            .engine
            .pull(ACTOR, reader, Anchor::FirstContact)
            .await
            .unwrap()
            .assurance
    };
    setup.take_requests();
    assert_eq!(pull().await, Assurance::Unproven(UnprovenReason::Missing));
    assert_eq!(setup.record().await["central"]["epoch"], Value::Null);

    setup.api.0.lock().unwrap().proof = Some(proof.clone());
    assert!(matches!(pull().await, Assurance::Proven { links: 1, .. }));
    let central = setup.record().await["central"].clone();
    assert_eq!(central["proven"], json!(1));
    assert_eq!(central["waiting"], json!([]));
    assert_eq!(central["epoch"]["number"], json!(0));
    assert!(matches!(pull().await, Assurance::Proven { links: 1, .. }));
    assert_eq!(
        setup.take_requests(),
        [
            format!("GET {LOG_PATH}?proveFrom=0"),
            format!("GET {LOG_PATH}?proveFrom=0"),
            format!("GET {LOG_PATH}?proveFrom=1"),
        ]
    );

    // A proof that cannot be read counts as missing.
    for field in ["epoch", "tree"] {
        let mut unreadable = proof.clone();
        unreadable[field] = json!("AAAA");
        setup.api.0.lock().unwrap().proof = Some(unreadable);
        assert_eq!(pull().await, Assurance::Unproven(UnprovenReason::Missing));
    }
}

/// A later version can change the format of proofs. This does not stop clients that ignore them.
#[tokio::test]
async fn unknown_proof_format() {
    let setup = Setup::new().await;
    setup.append(Draft::Genesis).await.unwrap();

    for proof in [
        json!({ "epoch": "not base64!", "signatures": [], "tree": "" }),
        json!({ "epoch": "AAAA" }),
        json!("AAAA"),
    ] {
        setup.api.0.lock().unwrap().proof = Some(proof);
        assert_eq!(setup.pull(Replay::Full).await, Outbox::Empty);
    }
}
