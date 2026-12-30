//! Four auditors in the process of the server. One signs every epoch it is shown.

use std::sync::Mutex;

use bitwarden_crypto::{KeyStore, SignedObject, SigningNamespace};
use bitwarden_trust_log::{Bitwarden, StoreKey};
use chrono::{DateTime, Utc};
use ciborium::Value;

use crate::{
    central::{AuditStorageError, Auditor, AuditorState, AuditorStorage, LogId, Proposal, Quorum},
    keys::{E2eIds, E2eSigningKey, add_key},
};

const HONEST: usize = 3;
const DISHONEST: usize = 1;

#[derive(Default)]
struct Memory(Mutex<Option<AuditorState>>);

#[async_trait::async_trait]
impl AuditorStorage for Memory {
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

pub struct Auditors {
    honest: Vec<Auditor<Memory>>,
    keys: KeyStore<E2eIds>,
    pub quorum: Quorum,
}

impl Auditors {
    pub fn new(log_id: LogId) -> Self {
        let keys = KeyStore::default();
        let verifying_keys = (0..HONEST + DISHONEST)
            .map(|id| add_key(&keys, E2eSigningKey::Auditor(id)))
            .collect();

        Self {
            honest: (0..HONEST)
                .map(|_| Auditor::new(log_id, Memory::default()))
                .collect(),
            keys,
            quorum: Quorum::new(verifying_keys, DISHONEST).unwrap(),
        }
    }

    /// Returns the signatures of the auditors that accept the last proposal of `history`.
    pub async fn sign(&self, history: &[Proposal], now: DateTime<Utc>) -> Vec<SignedObject> {
        let mut signatures = Vec::new();
        for (id, auditor) in self.honest.iter().enumerate() {
            let key = StoreKey::new(&self.keys, E2eSigningKey::Auditor(id));
            signatures.extend(auditor.audit(history, now, &key).await);
        }

        let hash = history.last().unwrap().epoch.hash::<Bitwarden>();
        let signature = self.keys.context().sign(
            E2eSigningKey::Auditor(HONEST),
            &Value::Bytes(hash.as_bytes().to_vec()),
            &SigningNamespace::CentralLogEpoch,
        );
        signatures.push(signature.unwrap());
        signatures
    }
}
