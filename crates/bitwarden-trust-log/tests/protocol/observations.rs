//! What clients believe to be proven, compared with each other.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Mutex,
};

use bitwarden_trust_log::protocol::{log::ActorId, sync::Assurance};
use chrono::{DateTime, Utc};

use crate::{
    common::{EncodedLink, StoredLog},
    network::MAX_AGE,
    wire::outer_hash,
};

#[derive(Default)]
struct Observed {
    /// The hash of every proven link.
    hashes: Vec<[u8; 32]>,
    /// The number of proven links at the time of each epoch.
    links: BTreeMap<DateTime<Utc>, u64>,
}

/// Two clients contradict each other.
#[derive(Debug, PartialEq, Eq)]
pub enum Disagreement {
    /// They were shown different links.
    Links,
    /// The later epoch had fewer links.
    Rollback,
}

/// Collects what every client was shown as proven.
#[derive(Default)]
pub struct Observations(Mutex<HashMap<ActorId, Observed>>);

impl Observations {
    /// Records what a client stored after a sync.
    pub fn add(
        &self,
        actor: ActorId,
        assurance: Assurance,
        stored: &StoredLog,
        now: DateTime<Utc>,
    ) -> Result<(), Disagreement> {
        let Assurance::Proven { links, time } = assurance else {
            return Ok(());
        };
        assert!(now - time <= MAX_AGE, "The epoch is recent");

        let proven = &stored.served.links[..usize::try_from(links).unwrap()];
        let hash = |link: &EncodedLink| outer_hash(&link.outer);
        let hashes: Vec<_> = proven.iter().map(hash).collect();

        let mut actors = self.0.lock().unwrap();
        let observed = actors.entry(actor).or_default();
        let known = hashes.len().min(observed.hashes.len());
        if hashes[..known] != observed.hashes[..known] {
            return Err(Disagreement::Links);
        }
        observed.hashes.extend(&hashes[known..]);

        let before = observed.links.range(..=time).next_back();
        let after = observed.links.range(time..).next();
        let is_rollback = before.is_some_and(|(_, before)| *before > links)
            || after.is_some_and(|(_, after)| *after < links);
        if is_rollback {
            return Err(Disagreement::Rollback);
        }

        observed.links.insert(time, links);
        Ok(())
    }
}
