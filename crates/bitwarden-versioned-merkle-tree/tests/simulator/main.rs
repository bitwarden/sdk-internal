//! Simulates a server that keeps the tree in a directory, and clients that query it.
//!
//! The scenarios print storage, latency and bandwidth. Latency includes the file system, with
//! records in its cache:
//!
//! ```text
//! cargo test --release -p bitwarden-versioned-merkle-tree --test simulator -- \
//!     --include-ignored --nocapture --test-threads=1
//! ```

#![allow(clippy::unwrap_used, clippy::print_stdout)]

mod dir_storage;
mod simulation;
mod size_storage;

use std::{fs, sync::Barrier, thread};

use bitwarden_versioned_merkle_tree::{
    CommitError, Epoch, EpochHeader, LookupError, VersionedMerkleTree,
};
use dir_storage::DirStorage;
use simulation::{Simulation, append, key, latest_header, megabytes, value};
use size_storage::SizeStorage;
use tempfile::TempDir;

const ROOT_RECORD: &str = "root";

/// Keys from here on are never added.
const ABSENT: u64 = 1 << 40;

/// Appends entries, and queries old and new epochs.
async fn append_and_query(entries: u64, epochs: u64) {
    let simulation = Simulation::new();
    let growth = simulation.append_evenly(entries, epochs).await;
    println!("\n{growth}");

    let per_epoch = entries / epochs;
    let latest = epochs - 1;
    for number in [0, latest / 2, latest] {
        let epoch = Epoch::new(number);
        let trusted = simulation.tree.header(epoch).await.unwrap().hash();
        let added = (number + 1) * per_epoch;

        let present = simulation
            .measure(epoch, trusted, 0..added, |key| Some(value(key, 0)))
            .await;
        println!("present keys at epoch {number}, with {added} entries\n{present}");
        assert!(present.average_proof() < 1024);

        // Includes keys that only later epochs add.
        let absent = simulation
            .measure(epoch, trusted, ABSENT..ABSENT + entries, |_| None)
            .await;
        println!("absent keys at epoch {number}, with {added} entries\n{absent}");
        assert!(absent.average_proof() < 1024);

        if number < latest {
            simulation
                .measure(epoch, trusted, added..entries, |_| None)
                .await;
        }
    }
}

#[tokio::test]
async fn append_10_thousand_entries() {
    append_and_query(10_000, 20).await;
}

#[tokio::test]
#[ignore = "takes minutes, and writes 4 GB in 922,000 files"]
async fn append_1_million_entries() {
    append_and_query(1_000_000, 100).await;
}

/// Inserts `initial` entries in one epoch. Then, for each size, adds 1000 epochs with that many new
/// entries.
async fn size_after_1000_epochs(initial: u64, sizes: &[u64]) {
    const EPOCHS: u64 = 1_000;

    let storage = SizeStorage::default();
    let tree = VersionedMerkleTree::new(storage.clone());

    append(&tree, 0..initial, 0).await;
    let first = storage.traffic();
    println!(
        "\n{initial} initial entries: {} in {} records, {} in 4 KiB blocks",
        megabytes(first.written_bytes),
        first.writes,
        megabytes(first.written_blocks_bytes)
    );

    let mut next = initial;
    for size in sizes {
        let before = storage.traffic();
        for _ in 0..EPOCHS {
            append(&tree, next..next + size, 0).await;
            next += size;
        }

        let added = storage.traffic().since(before);
        println!(
            "{EPOCHS} epochs with {size} new entries each: +{} in {} records, +{} in 4 KiB blocks",
            megabytes(added.written_bytes),
            added.writes,
            megabytes(added.written_blocks_bytes)
        );
        assert!(added.writes >= EPOCHS);
    }
}

#[tokio::test]
async fn size_of_10_thousand_entries_and_1000_epochs() {
    size_after_1000_epochs(10_000, &[0, 1]).await;
}

#[tokio::test]
#[ignore = "takes minutes, and gigabytes of memory"]
async fn size_of_10_million_entries_and_1000_epochs() {
    size_after_1000_epochs(10_000_000, &[0, 10, 100, 1_000]).await;
}

/// The counted sizes are those of the files.
#[tokio::test]
async fn size_storage_counts_like_the_directory() {
    let simulation = Simulation::new();
    let storage = SizeStorage::default();
    let tree = VersionedMerkleTree::new(storage.clone());

    for (keys, version) in [(0..2_000, 0), (2_000..2_100, 0), (50..60, 1), (0..0, 0)] {
        let header = append(&tree, keys.clone(), version).await;
        assert_eq!(simulation.append(keys, version).await, header);
    }

    assert_eq!(storage.traffic(), simulation.traffic());
}

/// The same entries need more storage in more epochs, but have the same root hash.
#[tokio::test]
async fn smaller_epochs_need_more_storage() {
    const ENTRIES: u64 = 5_000;
    let mut previous: Option<(u64, EpochHeader)> = None;

    for epochs in [1, 10, 100] {
        let simulation = Simulation::new();
        let growth = simulation.append_evenly(ENTRIES, epochs).await;
        println!("\n{growth}");

        let header = simulation
            .tree
            .header(Epoch::new(epochs - 1))
            .await
            .unwrap();
        if let Some((written, other)) = previous {
            assert!(growth.total.written_bytes > written);
            assert_eq!(header.root_hash, other.root_hash);
            assert_ne!(header.hash(), other.hash());
        }
        previous = Some((growth.total.written_bytes, header));
    }
}

/// Every version of one key stays available, and each update writes one path.
#[tokio::test]
async fn one_key_is_updated_often() {
    const ENTRIES: u64 = 5_000;
    const UPDATES: u64 = 100;
    const HOT: u64 = 7;

    let simulation = Simulation::new();
    simulation.append(0..ENTRIES, 0).await;
    let before = simulation.traffic();
    for version in 1..=UPDATES {
        simulation.append(HOT..HOT + 1, version).await;
    }

    let written = simulation.traffic().since(before);
    println!(
        "\n1 update among {ENTRIES} entries writes {} B in {} files",
        written.written_bytes / UPDATES,
        written.writes / UPDATES
    );
    assert!(written.writes <= 3 * UPDATES);

    for version in 0..=UPDATES {
        let found = simulation.tree.lookup(&key(HOT), Epoch::new(version)).await;
        assert_eq!(found.unwrap(), Some(value(HOT, version)));
    }
}

/// An epoch without changes stores only the root. Its epoch hash still changes.
#[tokio::test]
async fn idle_epochs_store_only_the_root() {
    let simulation = Simulation::new();
    let mut previous = simulation.append(0..1_000, 0).await;
    let before = simulation.traffic();

    for _ in 0..50 {
        let header = simulation.append(0..0, 0).await;
        assert_eq!(header.root_hash, previous.root_hash);
        assert_eq!(header.previous_root_hash, previous.root_hash);
        assert_ne!(header.hash(), previous.hash());

        let records = simulation.storage.records(header.epoch);
        assert_eq!(records.into_iter().collect::<Vec<_>>(), [ROOT_RECORD]);
        previous = header;
    }

    let written = simulation.traffic().since(before);
    println!(
        "\nan idle epoch among 1000 entries writes {} B",
        written.written_bytes / written.writes
    );
}

/// A client that has every header can check that each one follows the one before.
#[tokio::test]
async fn headers_link_to_each_other() {
    let simulation = Simulation::new();
    for number in 0..20 {
        simulation.append(number * 10..(number + 1) * 10, 0).await;
    }

    let mut previous_root_hash = EpochHeader::NO_PREVIOUS;
    for number in 0..20 {
        let header = simulation.tree.header(Epoch::new(number)).await.unwrap();
        assert_eq!(header.epoch, Epoch::new(number));
        assert_eq!(header.previous_root_hash, previous_root_hash);
        previous_root_hash = header.root_hash;
    }
}

/// Another process can open the directory. An epoch that was not finished is ignored.
#[tokio::test]
async fn directory_is_reopened_after_a_crash() {
    let simulation = Simulation::new();
    let first = simulation.append(0..1_000, 0).await;

    let unfinished = simulation.directory.path().join(".unfinished-crash");
    fs::create_dir(&unfinished).unwrap();
    fs::write(unfinished.join(ROOT_RECORD), b"half").unwrap();

    let reopened = VersionedMerkleTree::new(DirStorage::open(simulation.directory.path()));
    assert_eq!(reopened.latest_epoch().await.unwrap(), Some(Epoch::FIRST));
    assert_eq!(reopened.header(Epoch::FIRST).await.unwrap(), first);

    let pending = reopened
        .prepare(latest_header(&reopened).await, &[(&key(5), value(5, 1))])
        .await
        .unwrap();
    let second = reopened.commit(pending).await.unwrap();
    assert_eq!(second, Epoch::new(1));
    assert_eq!(
        simulation.tree.lookup(&key(5), second).await.unwrap(),
        Some(value(5, 1))
    );
}

/// Of several servers that write the same epoch at once, one succeeds.
#[test]
fn one_of_several_writers_wins() {
    const WRITERS: u64 = 8;
    const ROUNDS: u64 = 20;

    let directory = TempDir::new().unwrap();
    let barrier = Barrier::new(WRITERS as usize);

    for round in 0..ROUNDS {
        let results: Vec<_> = thread::scope(|scope| {
            let writers: Vec<_> = (0..WRITERS)
                .map(|writer| {
                    let (directory, barrier) = (&directory, &barrier);
                    scope.spawn(move || {
                        block_on(async {
                            let tree = VersionedMerkleTree::new(DirStorage::open(directory.path()));
                            let update = [(&key(1)[..], value(writer, round))];
                            let pending = tree
                                .prepare(latest_header(&tree).await, &update)
                                .await
                                .unwrap();

                            barrier.wait();
                            tree.commit(pending).await
                        })
                    })
                })
                .collect();

            writers
                .into_iter()
                .map(|writer| writer.join().unwrap())
                .collect()
        });

        let winners: Vec<_> = (0..WRITERS)
            .filter(|writer| results[*writer as usize].is_ok())
            .collect();
        assert_eq!(winners.len(), 1, "{results:?}");
        assert!(results.iter().all(|result| matches!(
            result,
            Ok(epoch) | Err(CommitError::Conflict { epoch }) if *epoch == Epoch::new(round)
        )));

        let tree = VersionedMerkleTree::new(DirStorage::open(directory.path()));
        let found = block_on(tree.lookup(&key(1), Epoch::new(round))).unwrap();
        assert_eq!(found, Some(value(winners[0], round)));
    }
}

/// A changed file is reported, and does not affect other epochs.
#[tokio::test]
async fn changed_file_is_reported() {
    let simulation = Simulation::new();
    simulation.append(0..1_000, 0).await;
    simulation.append(0..1_000, 1).await;

    // Changes the value of the last leaf in every tile below the root.
    let directory = simulation.directory.path().join("1");
    for name in simulation.storage.records(Epoch::new(1)) {
        if name == ROOT_RECORD {
            continue;
        }

        let path = directory.join(name);
        let mut record = fs::read(&path).unwrap();
        *record.last_mut().unwrap() ^= 1;
        fs::write(path, record).unwrap();
    }

    let mut reported = 0;
    for number in 0..1_000 {
        match simulation.tree.lookup(&key(number), Epoch::new(1)).await {
            // The leaf is in the root tile.
            Ok(found) => assert_eq!(found, Some(value(number, 1))),
            Err(LookupError::Corrupt { .. }) => reported += 1,
            Err(error) => panic!("{error}"),
        }

        let old = simulation.tree.lookup(&key(number), Epoch::FIRST).await;
        assert_eq!(old.unwrap(), Some(value(number, 0)));
    }
    assert!(reported > 900, "{reported}");
}

#[cfg(feature = "conformance")]
#[tokio::test]
async fn directory_follows_the_storage_contract() {
    let directory = TempDir::new().unwrap();
    let storage = DirStorage::open(directory.path());

    bitwarden_versioned_merkle_tree::conformance::check_storage(&storage).await;
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}
