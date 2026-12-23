//! What the server stores and serves.

use std::{collections::HashMap, sync::Arc};

use bitwarden_crypto::CoseSerializable;
use bitwarden_trust_log::ActorId;
use data_encoding::BASE64;
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::format::{Link, Outer, Query, Upload, entry, entry_key};
use crate::central::{CentralLog, EpochProof};

type Tamper = Arc<dyn Fn(&mut Value) + Send + Sync>;

/// The most confidential messages a reader is served.
#[derive(Clone, Copy)]
pub enum Access {
    Public = 0,
    Owner = 2,
}

/// The links and public keys of one actor.
#[derive(Clone, Default)]
pub struct Log {
    pub links: Vec<Link>,
    pub keys: Vec<Vec<u8>>,
}

/// One version of everything the server stores. An honest server has one.
#[derive(Clone)]
pub struct View {
    pub logs: HashMap<ActorId, Log>,
    pub central: CentralLog,
    /// Whether new links are added to the central log.
    pub is_recording: bool,
    /// Changes every served log.
    pub tamper: Option<Tamper>,
}

impl View {
    pub fn new(central: CentralLog) -> Self {
        Self {
            logs: HashMap::new(),
            central,
            is_recording: true,
            tamper: None,
        }
    }

    pub fn links(&self, actor: ActorId) -> &[Link] {
        self.logs.get(&actor).map_or(&[], |log| &log.links)
    }

    /// Removes the links from `length` on, but not from the central log.
    pub fn truncate(&mut self, actor: ActorId, length: usize) {
        if let Some(log) = self.logs.get_mut(&actor) {
            log.links.truncate(length);
        }
    }

    pub fn tamper(&mut self, change: impl Fn(&mut Value) + Send + Sync + 'static) {
        self.tamper = Some(Arc::new(change));
    }

    /// Stores a link and adds it to the central log.
    pub fn store(&mut self, actor: ActorId, upload: Upload) -> StatusCode {
        let log = self.logs.entry(actor).or_default();
        let sequence = upload.outer.sequence;
        let stored = usize::try_from(sequence)
            .ok()
            .and_then(|sequence| log.links.get(sequence));
        if stored.is_some_and(|stored| stored.outer == upload.link.outer) {
            return StatusCode::NO_CONTENT;
        }

        let is_next = sequence == log.links.len() as u64 && upload.follows(log.links.last());
        if !is_next {
            return StatusCode::CONFLICT;
        }

        // The first key signs the link that adds it.
        let is_genesis = log.links.is_empty();
        let signers = match &upload.verifying_key {
            Some(key) if is_genesis => std::slice::from_ref(key),
            _ => &log.keys,
        };
        if !upload.is_signed_by(signers) {
            return StatusCode::UNPROCESSABLE_ENTITY;
        }

        log.keys.extend(upload.verifying_key);
        log.links.push(upload.link);
        if self.is_recording {
            self.record(actor, sequence);
        }
        StatusCode::NO_CONTENT
    }

    /// Adds a stored link to the central log.
    pub fn record(&mut self, actor: ActorId, sequence: u64) {
        let link = &self.links(actor)[usize::try_from(sequence).unwrap()];
        let (key, value) = entry(actor, sequence, link);
        self.central.insert(key, value).unwrap();
    }

    /// Returns the body of the answer to a `GET`. A `length` serves an older state of the log.
    pub fn serve(
        &self,
        actor: ActorId,
        query: &Query,
        access: Access,
        length: Option<usize>,
    ) -> Value {
        let links = self.links(actor);
        let links = &links[..length.unwrap_or(links.len())];
        let keys = self.logs.get(&actor).map_or(&[][..], |log| &log.keys);

        let served = links.iter().enumerate().map(|(sequence, link)| {
            let is_last = sequence + 1 == links.len();
            serve_link(link, query, access, is_last)
        });
        let mut body = json!({
            "links": served.collect::<Vec<_>>(),
            "verifyingKeys": keys.iter().map(|key| BASE64.encode(key)).collect::<Vec<_>>(),
        });

        let proof = query.prove_from.and_then(|from| {
            let keys: Vec<_> = (from..=links.len() as u64)
                .map(|sequence| entry_key(actor, sequence))
                .collect();
            self.central.prove(&keys)
        });
        if let Some(proof) = proof {
            body["proof"] = encode_proof(&proof);
        }

        if let Some(tamper) = &self.tamper {
            tamper(&mut body);
        }
        body
    }
}

fn serve_link(link: &Link, query: &Query, access: Access, is_last: bool) -> Value {
    let outer = Outer::parse(&link.outer).unwrap();
    let is_requested = match &query.types {
        None => true,
        Some(types) => outer.is_key_event() || types.contains(&outer.message_type),
    };

    let mut served = json!({ "outer": BASE64.encode(&link.outer) });
    if is_requested || is_last {
        served["signature"] = json!(BASE64.encode(&link.signature));
    }
    if is_requested && outer.visibility <= access as u64 {
        served["inner"] = json!(BASE64.encode(&link.inner));
    }
    served
}

fn encode_proof(proof: &EpochProof) -> Value {
    let signatures = proof.epoch.signatures.iter();
    json!({
        "epoch": BASE64.encode(&proof.epoch.epoch.to_bytes()),
        "signatures": signatures
            .map(|signature| BASE64.encode(signature.to_cose().as_ref()))
            .collect::<Vec<_>>(),
        "tree": BASE64.encode(&proof.tree.to_bytes()),
    })
}
