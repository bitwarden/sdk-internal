//! A device with the real client: `SyncEngine`, `HttpRemote`, `SdkStorage` and an SDK `Client`.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex},
};

use bitwarden_core::{
    Client, ClientSettings,
    auth::{ClientManagedTokenHandler, ClientManagedTokens},
    client::FromClientPart,
};
use bitwarden_crypto::{CoseKeyThumbprintExt, KeyStore};
use bitwarden_state::repository::{Repository, RepositoryError};
use bitwarden_trust_log::{
    ActorId, Anchor, KeyScope, Message, MessageType, Replay, RevocationReason, RevokeKeyBody,
    StoreKey, TrustLog, Visibility, signature_key,
    sync::{Appended, Draft, Reader, SessionError, SyncEngine, SyncError, Synced},
};
use bitwarden_trust_log_sync::{HttpRemote, SdkStorage, TrustLogRecord};
use tokio::sync::Barrier;

use crate::{
    emulator::{Connection, Emulator},
    keys::{E2eIds, E2eSigningKey, FIRST_KEY, SECOND_KEY},
    messages::registry,
};

#[derive(Debug)]
struct AccessToken(String);

#[async_trait::async_trait]
impl ClientManagedTokens for AccessToken {
    async fn get_access_token(&self) -> Option<String> {
        Some(self.0.clone())
    }
}

/// Keeps records as JSON.
#[derive(Default)]
struct Disk {
    records: Mutex<HashMap<String, String>>,
    /// The next save waits here.
    barrier: Mutex<Option<Arc<Barrier>>>,
}

#[async_trait::async_trait]
impl Repository<TrustLogRecord> for Disk {
    async fn get(&self, key: String) -> Result<Option<TrustLogRecord>, RepositoryError> {
        let records = self.records.lock().unwrap();
        let record = records.get(&key).map(|json| serde_json::from_str(json));
        Ok(record.transpose()?)
    }

    async fn list(&self) -> Result<Vec<TrustLogRecord>, RepositoryError> {
        unimplemented!("Not used by the trust log")
    }

    async fn set(&self, key: String, value: TrustLogRecord) -> Result<(), RepositoryError> {
        let barrier = self.barrier.lock().unwrap().take();
        if let Some(barrier) = barrier {
            barrier.wait().await;
        }

        let json = serde_json::to_string(&value)?;
        self.records.lock().unwrap().insert(key, json);
        Ok(())
    }

    async fn set_bulk(&self, _: Vec<(String, TrustLogRecord)>) -> Result<(), RepositoryError> {
        unimplemented!("Not used by the trust log")
    }

    async fn remove(&self, _: String) -> Result<(), RepositoryError> {
        unimplemented!("Not used by the trust log")
    }

    async fn remove_bulk(&self, _: Vec<String>) -> Result<(), RepositoryError> {
        unimplemented!("Not used by the trust log")
    }

    async fn remove_all(&self) -> Result<(), RepositoryError> {
        unimplemented!("Not used by the trust log")
    }
}

pub struct Device {
    owner: ActorId,
    engine: SyncEngine<HttpRemote, SdkStorage>,
    disk: Arc<Disk>,
    keys: KeyStore<E2eIds>,
    /// The device, as the server sees it.
    pub connection: Connection,
}

impl Device {
    /// Signs in a device with empty storage.
    pub fn new(emulator: &Emulator, owner: ActorId, keys: &KeyStore<E2eIds>) -> Self {
        let connection = emulator.sign_in(owner);
        Self::open(emulator, owner, keys.clone(), connection, Arc::default())
    }

    /// Stops the device, and starts it again with what it stored.
    pub fn restart(self, emulator: &Emulator) -> Self {
        let Self {
            owner,
            disk,
            keys,
            connection,
            ..
        } = self;
        Self::open(emulator, owner, keys, connection, disk)
    }

    fn open(
        emulator: &Emulator,
        owner: ActorId,
        keys: KeyStore<E2eIds>,
        connection: Connection,
        disk: Arc<Disk>,
    ) -> Self {
        let settings = ClientSettings {
            api_url: emulator.url(),
            ..Default::default()
        };
        let token = Arc::new(AccessToken(connection.token.clone()));
        let client =
            Client::new_with_token_handler(Some(settings), ClientManagedTokenHandler::new(token));

        let remote = HttpRemote::new(client.get_part());
        let storage = SdkStorage::new(disk.clone());
        let clock = emulator.clock.clone();
        let engine = SyncEngine::new(remote, storage, registry())
            .with_central_log(emulator.policy())
            .with_clock(move || clock.now());

        Self {
            owner,
            engine,
            disk,
            keys,
            connection,
        }
    }

    /// Makes the next save wait until as many devices as the barrier needs are saving. A device
    /// saves after it fetched a log.
    pub fn wait_at(&self, barrier: &Arc<Barrier>) {
        *self.disk.barrier.lock().unwrap() = Some(barrier.clone());
    }

    fn signer(&self, key: E2eSigningKey) -> StoreKey<'_, E2eIds> {
        StoreKey::new(&self.keys, key)
    }

    /// Starts a log for `actor`.
    pub async fn create_for(&self, actor: ActorId) -> Result<Appended, SyncError> {
        self.engine
            .append(actor, Draft::Genesis, &self.signer(FIRST_KEY))
            .await
    }

    /// Starts the log of the owner.
    pub async fn create(&self) -> Result<Appended, SyncError> {
        self.create_for(self.owner).await
    }

    pub async fn append(&self, message: Message) -> Result<Appended, SyncError> {
        self.append_as(message, FIRST_KEY).await
    }

    pub async fn append_as(
        &self,
        message: Message,
        key: E2eSigningKey,
    ) -> Result<Appended, SyncError> {
        let draft = Draft::Message {
            message,
            new_key: None,
        };
        self.engine
            .append(self.owner, draft, &self.signer(key))
            .await
    }

    /// Adds the second key.
    pub async fn add_key(&self) -> Result<Appended, SyncError> {
        let key = self.keys.context().get_verifying_key(SECOND_KEY).unwrap();
        let body = signature_key(&key, KeyScope::Default).unwrap();
        let draft = Draft::Message {
            message: Message::AddKey(body),
            new_key: Some(key),
        };
        self.engine
            .append(self.owner, draft, &self.signer(FIRST_KEY))
            .await
    }

    /// Revokes the first key with the second one.
    pub async fn revoke_key(&self) -> Result<Appended, SyncError> {
        let key = self.keys.context().get_verifying_key(FIRST_KEY).unwrap();
        let body = signature_key(&key, KeyScope::Default).unwrap();
        let message = Message::RevokeKey(RevokeKeyBody {
            key_id: body.key_id,
            reason: RevocationReason::Rotation,
        });
        self.append_as(message, SECOND_KEY).await
    }

    /// Reads the complete log of the owner.
    pub async fn pull(&self) -> Result<Synced, SyncError> {
        self.pull_with(Replay::Full).await
    }

    /// Reads the log of the owner.
    pub async fn pull_with(&self, replay: Replay) -> Result<Synced, SyncError> {
        self.read(self.owner, replay, Visibility::Private).await
    }

    /// Requires a link signed by a key of the owner.
    fn own_log(&self) -> Anchor {
        let ctx = self.keys.context();
        let keys = [FIRST_KEY, SECOND_KEY].map(|key| {
            let key = ctx.get_verifying_key(key).unwrap();
            key.thumbprint().unwrap().into()
        });
        Anchor::SignedBy(keys.to_vec())
    }

    /// Reads the log of any actor.
    pub async fn read(
        &self,
        actor: ActorId,
        replay: Replay,
        entitlement: Visibility,
    ) -> Result<Synced, SyncError> {
        let reader = Reader {
            replay,
            entitlement,
        };
        let anchor = if actor == self.owner {
            self.own_log()
        } else {
            Anchor::FirstContact
        };
        self.engine.pull(actor, reader, anchor).await
    }

    /// Returns the log of the owner as of the last sync.
    pub async fn stored(&self) -> Result<Option<TrustLog>, SyncError> {
        self.engine.stored(self.owner).await
    }
}

/// Returns sparse replay of some message types.
pub fn sparse(types: &[MessageType]) -> Replay {
    let types: BTreeSet<_> = types.iter().copied().collect();
    Replay::Sparse { types }
}

/// Returns the error of a session.
pub fn refusal<T: std::fmt::Debug>(result: Result<T, SyncError>) -> SessionError {
    match result {
        Err(SyncError::Session(error)) => error,
        other => panic!("Unexpected result {other:?}"),
    }
}

/// Returns the application messages of a log.
pub fn messages(log: &TrustLog) -> Vec<Message> {
    let messages = log.messages().iter().map(|(_, message)| message);
    messages
        .filter(|message| matches!(message, Message::Application { .. }))
        .cloned()
        .collect()
}
