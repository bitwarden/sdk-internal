//! Compares a served log with the central log.
//!
//! Every link has an entry in the central log. A log ends where the entries end:
//!
//! ```text
//!  entry of link:   0        1        2        3
//!                present  present  present  absent
//!                                     ^ last link
//! ```

use bitwarden_central_log::{EntryKey, EntryValue, EpochHash, EpochProof, LogId, Lookup, Quorum};
use chrono::{DateTime, TimeDelta, Utc};
use thiserror::Error;

use crate::{
    ActorId, EncodedLink, LinkHash,
    encoding::{HashDomain, encode, hash},
};

/// Which central log to compare with, and when to warn.
#[derive(Clone, Debug)]
pub struct CentralPolicy {
    /// The central log of the server.
    pub log_id: LogId,
    /// The trusted auditors.
    pub quorum: Quorum,
    /// How old the last epoch can be. Must be longer than the time between epochs.
    pub max_age: TimeDelta,
    /// How long a link can be missing from new epochs. Must be longer than the time between
    /// epochs.
    pub max_delay: TimeDelta,
}

/// What the central log says about a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Assurance {
    /// The engine has no [`CentralPolicy`].
    NotChecked,
    /// Everyone is shown the same log.
    Proven {
        /// The log had exactly this many links. Later links are not proven yet.
        links: u64,
        /// When the epoch was created.
        time: DateTime<Utc>,
    },
    /// The server may hide links, or show others a different log.
    Unproven(UnprovenReason),
}

/// Why a log is not proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnprovenReason {
    /// The server gave no proof.
    Missing,
    /// Too few auditors signed the epoch, or the proof does not belong to it or to the log.
    Invalid,
    /// The epoch is too old, or the local clock is wrong.
    Outdated,
    /// The link with this sequence number is missing from the central log for too long.
    Overdue(u64),
}

/// The central log shows that the server lied.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum CentralLogError {
    /// The served log misses a link.
    #[error("The server hides link {0}")]
    HiddenLink(u64),
    /// Others are shown a different link.
    #[error("Link {0} differs from the central log")]
    ForkedLink(u64),
    /// Two versions of an epoch are signed. More auditors are dishonest than expected.
    #[error("Auditors signed two versions of epoch {0}")]
    ForkedEpoch(u64),
}

/// The epoch a log was last compared with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeenEpoch {
    /// The number of the epoch.
    pub number: u64,
    /// The hash of the epoch.
    pub hash: EpochHash,
}

/// What was learned from the central log about one log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CentralState {
    /// The central log.
    pub log_id: LogId,
    /// The newest epoch seen with this log.
    pub epoch: Option<SeenEpoch>,
    /// How many links are proven.
    pub proven: u64,
    /// When each later link was first seen, in milliseconds since the Unix epoch.
    pub waiting: Vec<i64>,
}

impl CentralState {
    /// Records when links were first seen.
    pub(super) fn note_links(&mut self, links: &[EncodedLink], now: DateTime<Utc>) {
        let proven = usize::try_from(self.proven).unwrap_or(usize::MAX);
        let waiting = links.len().saturating_sub(proven);
        let now = now.timestamp_millis();

        // A later time comes from a wrong clock, and would delay the warning.
        for seen in &mut self.waiting {
            *seen = now.min(*seen);
        }
        self.waiting.resize(waiting, now);
    }

    fn set_proven(&mut self, proven: u64) {
        let added = usize::try_from(proven - self.proven).unwrap_or(usize::MAX);
        self.waiting.drain(..added.min(self.waiting.len()));
        self.proven = proven;
    }
}

/// Returns the key of a link in the central log.
pub fn entry_key(actor: ActorId, sequence: u64) -> EntryKey {
    let bytes = encode(&(actor, sequence));
    EntryKey::from_bytes(hash(HashDomain::CentralLogEntry, &bytes))
}

/// Returns the value of a link in the central log.
pub fn entry_value(link: LinkHash) -> EntryValue {
    EntryValue::from_bytes(*link.as_bytes())
}

impl CentralPolicy {
    /// Returns the stored state, or an empty one if it belongs to another central log.
    pub(super) fn state(&self, stored: Option<&CentralState>) -> CentralState {
        let stored = stored.filter(|state| state.log_id == self.log_id);

        stored.cloned().unwrap_or(CentralState {
            log_id: self.log_id,
            epoch: None,
            proven: 0,
            waiting: Vec::new(),
        })
    }

    /// Compares a verified log with an epoch, and updates `state`. An error also updates it, so
    /// that the server cannot go back to an epoch that hides the lie.
    pub(super) fn check(
        &self,
        actor: ActorId,
        links: &[EncodedLink],
        proof: Option<&EpochProof>,
        now: DateTime<Utc>,
        state: &mut CentralState,
    ) -> Result<Assurance, CentralLogError> {
        state.note_links(links, now);
        let Some(proof) = proof else {
            return Ok(Assurance::Unproven(UnprovenReason::Missing));
        };
        if !self.is_authentic(proof) {
            return Ok(Assurance::Unproven(UnprovenReason::Invalid));
        }

        let epoch = &proof.epoch.epoch;
        let seen = SeenEpoch {
            number: epoch.number,
            hash: epoch.hash(),
        };
        let is_fork = |last: SeenEpoch| last.number == seen.number && last.hash != seen.hash;
        if state.epoch.is_some_and(is_fork) {
            return Err(CentralLogError::ForkedEpoch(seen.number));
        }

        let is_older = state.epoch.is_some_and(|last| last.number > seen.number);
        if !is_older {
            state.epoch = Some(seen);
        }

        // Entries are never removed, so this also holds for an old epoch.
        let Some(proven) = count_proven(actor, links, proof, state.proven)? else {
            return Ok(Assurance::Unproven(UnprovenReason::Invalid));
        };
        state.set_proven(proven);

        if is_older {
            return Ok(Assurance::Unproven(UnprovenReason::Outdated));
        }

        let time = i64::try_from(epoch.timestamp)
            .ok()
            .and_then(DateTime::from_timestamp_millis);
        let Some(time) = time.filter(|time| (now - *time).abs() <= self.max_age) else {
            return Ok(Assurance::Unproven(UnprovenReason::Outdated));
        };

        let delay = |seen: &i64| time.timestamp_millis().saturating_sub(*seen);
        let is_overdue = |seen| delay(seen) > self.max_delay.num_milliseconds();
        if state.waiting.first().is_some_and(is_overdue) {
            return Ok(Assurance::Unproven(UnprovenReason::Overdue(proven)));
        }
        Ok(Assurance::Proven {
            links: proven,
            time,
        })
    }

    fn is_authentic(&self, proof: &EpochProof) -> bool {
        proof.epoch.epoch.log_id == self.log_id
            && proof.epoch.epoch.root == proof.tree.root()
            && self.quorum.is_met(&proof.epoch)
    }
}

/// Returns how many links are proven, given that the first `proven` are. `None` if the proof leaves
/// out where the log ends.
fn count_proven(
    actor: ActorId,
    links: &[EncodedLink],
    proof: &EpochProof,
    mut proven: u64,
) -> Result<Option<u64>, CentralLogError> {
    loop {
        let entry = match proof.tree.get(&entry_key(actor, proven)) {
            Lookup::Present(entry) => entry,
            Lookup::Absent => return Ok(Some(proven)),
            Lookup::NotCovered => return Ok(None),
        };

        let link = usize::try_from(proven)
            .ok()
            .and_then(|sequence| links.get(sequence))
            .ok_or(CentralLogError::HiddenLink(proven))?;
        if entry_value(LinkHash::of(&link.outer)) != entry {
            return Err(CentralLogError::ForkedLink(proven));
        }
        proven += 1;
    }
}
