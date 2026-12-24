use std::{
    fmt,
    ops::Range,
    time::{Duration, Instant},
};

use bitwarden_crypto_primitives::sha3_256;
use bitwarden_versioned_merkle_tree::{
    Epoch, EpochHash, EpochHeader, Proof, RootHash, Storage, ValueHash, VersionedMerkleTree,
};
use tempfile::TempDir;

use crate::dir_storage::{DirStorage, Traffic};

/// Epoch number, root hash and previous root hash.
const HEADER_LEN: usize = 8 + 32 + 32;

/// Tree in a temporary directory, which is removed with it.
pub struct Simulation {
    pub tree: VersionedMerkleTree<DirStorage>,
    pub storage: DirStorage,
    pub directory: TempDir,
}

pub fn key(number: u64) -> [u8; 8] {
    number.to_be_bytes()
}

/// Value of a key after `version` updates.
pub fn value(number: u64, version: u64) -> ValueHash {
    sha3_256::digest(format!("{number}/{version}").as_bytes()).into()
}

/// Root hash of the newest epoch, for tests that trust the storage.
pub async fn latest_root<S: Storage>(tree: &VersionedMerkleTree<S>) -> RootHash {
    match tree.latest_epoch().await.unwrap() {
        Some(latest) => tree.root_hash(latest).await.unwrap(),
        None => EpochHeader::NO_PREVIOUS,
    }
}

/// Adds an epoch in which the given keys have the value of `version`.
pub async fn append<S: Storage>(
    tree: &VersionedMerkleTree<S>,
    keys: Range<u64>,
    version: u64,
) -> EpochHeader {
    let updates: Vec<_> = keys
        .map(|number| (key(number), value(number, version)))
        .collect();
    let updates: Vec<_> = updates
        .iter()
        .map(|(key, value)| (&key[..], *value))
        .collect();

    let pending = tree
        .prepare(latest_root(tree).await, &updates)
        .await
        .unwrap();
    let header = pending.header();
    tree.commit(pending).await.unwrap();
    header
}

impl Simulation {
    pub fn new() -> Self {
        let directory = TempDir::new().unwrap();
        let storage = DirStorage::open(directory.path());

        Self {
            tree: VersionedMerkleTree::new(storage.clone()),
            storage,
            directory,
        }
    }

    /// See [`append`].
    pub async fn append(&self, keys: Range<u64>, version: u64) -> EpochHeader {
        append(&self.tree, keys, version).await
    }

    /// Adds `entries` new keys, split evenly over `epochs`.
    pub async fn append_evenly(&self, entries: u64, epochs: u64) -> Growth {
        let per_epoch = entries / epochs;
        let before = self.traffic();
        let mut times = Vec::new();
        let mut last_epoch = Traffic::default();

        for epoch in 0..epochs {
            let before = self.traffic();
            let start = Instant::now();
            self.append(epoch * per_epoch..(epoch + 1) * per_epoch, 0)
                .await;
            times.push(start.elapsed());
            last_epoch = self.traffic().since(before);
        }

        Growth {
            entries,
            epochs,
            total: self.traffic().since(before),
            last_epoch,
            times: Times::new(times),
        }
    }

    /// Looks up and proves keys that are spread over `keys`, as a client that trusts `trusted`.
    pub async fn measure(
        &self,
        epoch: Epoch,
        trusted: EpochHash,
        keys: Range<u64>,
        expected: impl Fn(u64) -> Option<ValueHash>,
    ) -> Queries {
        const SAMPLES: u64 = 2000;
        // A prime step spreads the samples over the epochs that added the keys.
        const STEP: u64 = 7919;

        let count = keys.end - keys.start;
        let samples: Vec<_> = (0..SAMPLES)
            .map(|sample| keys.start + sample * STEP % count)
            .collect();

        let before = self.traffic();
        let mut lookups = Vec::new();
        for &number in &samples {
            let start = Instant::now();
            let found = self.tree.lookup(&key(number), epoch).await.unwrap();
            lookups.push(start.elapsed());
            assert_eq!(found, expected(number), "key {number} at epoch {epoch}");
        }
        let traffic = self.traffic().since(before);

        let header = self.tree.header(epoch).await.unwrap();
        let mut proves = Vec::new();
        let mut verifies = Vec::new();
        let mut proof_sizes = Vec::new();
        for &number in &samples {
            let start = Instant::now();
            let proof = self.tree.prove(&key(number), epoch).await.unwrap();
            let bytes = proof.to_bytes();
            proves.push(start.elapsed());
            proof_sizes.push(bytes.len());

            let start = Instant::now();
            assert_eq!(header.hash(), trusted);
            let found = Proof::from_bytes(&bytes)
                .unwrap()
                .verify(&header.root_hash, &key(number))
                .unwrap();
            verifies.push(start.elapsed());
            assert_eq!(found, expected(number), "key {number} at epoch {epoch}");
        }

        proof_sizes.sort_unstable();
        Queries {
            samples: SAMPLES,
            traffic,
            lookups: Times::new(lookups),
            proves: Times::new(proves),
            verifies: Times::new(verifies),
            proof_sizes,
        }
    }

    pub fn traffic(&self) -> Traffic {
        self.storage.traffic()
    }
}

/// Sorted durations.
pub struct Times(Vec<Duration>);

impl Times {
    fn new(mut times: Vec<Duration>) -> Self {
        times.sort_unstable();
        Self(times)
    }
}

impl fmt::Display for Times {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let at = |percent: usize| self.0[(self.0.len() - 1) * percent / 100];

        write!(
            f,
            "p50 {:.1?}, p99 {:.1?}, max {:.1?}",
            at(50),
            at(99),
            at(100)
        )
    }
}

/// Cost of adding entries.
pub struct Growth {
    pub entries: u64,
    pub epochs: u64,
    pub total: Traffic,
    pub last_epoch: Traffic,
    times: Times,
}

impl fmt::Display for Growth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            entries,
            epochs,
            total,
            last_epoch,
            times,
        } = self;

        writeln!(f, "{entries} entries in {epochs} epochs")?;
        writeln!(
            f,
            "  storage     {} in {} files, {} in 4 KiB blocks, {} B per entry",
            megabytes(total.written_bytes),
            total.writes,
            megabytes(total.written_blocks_bytes),
            total.written_bytes / entries
        )?;
        writeln!(
            f,
            "  last epoch  read {} in {} files, wrote {} in {} files",
            megabytes(last_epoch.read_bytes),
            last_epoch.reads,
            megabytes(last_epoch.written_bytes),
            last_epoch.writes
        )?;
        write!(f, "  epoch time  {times}")
    }
}

/// Cost of queries at one epoch.
pub struct Queries {
    samples: u64,
    pub traffic: Traffic,
    lookups: Times,
    proves: Times,
    verifies: Times,
    /// Sorted.
    pub proof_sizes: Vec<usize>,
}

impl Queries {
    pub fn average_proof(&self) -> usize {
        self.proof_sizes.iter().sum::<usize>() / self.proof_sizes.len()
    }
}

impl fmt::Display for Queries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let average = self.average_proof();

        writeln!(f, "  lookup      {}", self.lookups)?;
        writeln!(
            f,
            "  storage     {:.2} files, {} B per lookup",
            self.traffic.reads as f64 / self.samples as f64,
            self.traffic.read_bytes / self.samples
        )?;
        writeln!(f, "  prove       {}", self.proves)?;
        writeln!(f, "  verify      {}", self.verifies)?;
        write!(
            f,
            "  to client   {} B: proof {average} B (max {} B), header {HEADER_LEN} B",
            average + HEADER_LEN,
            self.proof_sizes[self.proof_sizes.len() - 1]
        )
    }
}

pub fn megabytes(bytes: u64) -> String {
    format!("{:.2} MB", bytes as f64 / 1e6)
}
