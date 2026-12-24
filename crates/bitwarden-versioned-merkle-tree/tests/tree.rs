//! Tests of the public interface.

#![allow(clippy::unwrap_used)]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

use bitwarden_crypto_primitives::sha3_256;
use bitwarden_versioned_merkle_tree::{
    CommitError, Epoch, EpochHeader, InvalidProofError, LookupError, MemoryStorage, Position,
    PrepareError, Proof, RootHash, Storage, ValueHash, VersionedMerkleTree, WriteError,
};

/// Roots of the keys `key-0`, `key-1`, ... with the values `SHA3-256("value-0")`, ...
///
/// Computed with an independent Python implementation of the formats in the README.
const ROOT_VECTORS: [(usize, &str); 4] = [
    (
        0,
        "de2299cfc3a3416380b741afa9e25945e7decffc9f75a10048ab1255f09a18de",
    ),
    (
        1,
        "8130b44f2f080c6730ba4a0f37d74ce26a61585e9bac57490cf3ee6c3d8e723d",
    ),
    (
        3,
        "f556d3dc145a10e8c4822e15ed917dde2e32da65b601c0bd4987b2e3e94e37c6",
    ),
    (
        1000,
        "64306f15a8b7919bbf0509b3fe8d9c64618de55c5aeff6b22d5883c654028cf9",
    ),
];

/// Number of keys, key, and SHA3-256 of the encoded proof. Same source as [`ROOT_VECTORS`].
const PROOF_VECTORS: [(usize, &str, &str); 4] = [
    (
        3,
        "key-1",
        "e3ebda0173705f6e50e9655a057a116dc0eecaf55c28882332c4851377c782db",
    ),
    (
        3,
        "absent",
        "656e8a5837bd16aad522d3424c8f87bc7a61934d1d2583eb7b45c44393681c48",
    ),
    (
        1000,
        "key-7",
        "cb0c2089f9600d645eb7d8990ceb63190e82668476d1d2dc9fd5a56fb83c9a2e",
    ),
    (
        1000,
        "absent",
        "fe05df8bc70c3fbd5076e2c61c41ea73ccc489dd7122ca5fb5ac852f716a8e66",
    ),
];

/// Epoch hashes of [`numbered`] keys: 1 key in epoch 0, 3 keys in epoch 1, no change in epoch 2.
///
/// Computed in Python from [`ROOT_VECTORS`].
const EPOCH_HASH_VECTORS: [&str; 3] = [
    "f05e08580e666862f40c9c4f7763820316dadf2a4420c8f33ef8809e18e81af1",
    "21997fecb5438dd9b118281c8e4f976832fee3fa3b33bfaf1ab3b34d18f9e3cd",
    "cc85c6899d8dbe179e2e4dd7f938bf9047a1b61545074d98e03d4290514de7f9",
];

type Updates = Vec<(String, ValueHash)>;

fn value(number: usize) -> ValueHash {
    sha3_256::digest(format!("value-{number}").as_bytes()).into()
}

fn numbered(count: usize) -> Updates {
    (0..count)
        .map(|number| (format!("key-{number}"), value(number)))
        .collect()
}

/// Root hash of the newest epoch, for tests that trust the storage.
async fn latest_root<S: Storage>(tree: &VersionedMerkleTree<S>) -> RootHash {
    match tree.latest_epoch().await.unwrap() {
        Some(latest) => tree.root_hash(latest).await.unwrap(),
        None => EpochHeader::NO_PREVIOUS,
    }
}

async fn add<S: Storage>(
    tree: &VersionedMerkleTree<S>,
    updates: &[(String, ValueHash)],
) -> (Epoch, RootHash) {
    let updates: Vec<_> = updates
        .iter()
        .map(|(key, value)| (key.as_bytes(), *value))
        .collect();
    let pending = tree
        .prepare(latest_root(tree).await, &updates)
        .await
        .unwrap();
    let root = pending.root_hash();

    (tree.commit(pending).await.unwrap(), root)
}

/// Storage whose records can be changed by a test.
#[derive(Default)]
struct OpenStorage {
    records: Mutex<BTreeMap<(Epoch, Position), Vec<u8>>>,
}

impl OpenStorage {
    fn positions(&self, epoch: Epoch) -> Vec<String> {
        let records = self.records.lock().unwrap();
        records
            .keys()
            .filter(|(at, _)| *at == epoch)
            .map(|(_, position)| position.to_string())
            .collect()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("offline")]
struct OfflineError;

impl Storage for &OpenStorage {
    type Error = OfflineError;

    async fn latest_epoch(&self) -> Result<Option<Epoch>, OfflineError> {
        let records = self.records.lock().unwrap();
        Ok(records.keys().next_back().map(|(epoch, _)| *epoch))
    }

    async fn read(
        &self,
        epoch: Epoch,
        position: &Position,
    ) -> Result<Option<Vec<u8>>, OfflineError> {
        let records = self.records.lock().unwrap();
        Ok(records.get(&(epoch, position.clone())).cloned())
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<OfflineError>> {
        if self.latest_epoch().await.map_err(WriteError::Storage)? >= Some(epoch) {
            return Err(WriteError::EpochExists);
        }

        let mut stored = self.records.lock().unwrap();
        stored.extend(
            records
                .into_iter()
                .map(|(position, record)| ((epoch, position), record)),
        );
        Ok(())
    }
}

#[tokio::test]
async fn root_hashes_match_vectors() {
    for (count, expected) in ROOT_VECTORS {
        let tree = VersionedMerkleTree::new(MemoryStorage::new());
        let (epoch, root) = add(&tree, &numbered(count)).await;

        assert_eq!(hex::encode(root.as_bytes()), expected, "{count} keys");
        assert_eq!(tree.root_hash(epoch).await.unwrap(), root);
    }
}

#[tokio::test]
async fn proofs_match_vectors() {
    for (count, key, expected) in PROOF_VECTORS {
        let tree = VersionedMerkleTree::new(MemoryStorage::new());
        let (epoch, _) = add(&tree, &numbered(count)).await;
        let proof = tree.prove(key.as_bytes(), epoch).await.unwrap();

        let digest = sha3_256::digest(&proof.to_bytes());
        assert_eq!(hex::encode(digest), expected, "{key} of {count} keys");
    }
}

/// Compares every key at every epoch with a plain map, and each root with a tree built at once.
#[tokio::test]
async fn every_epoch_matches_a_map() {
    const EPOCHS: usize = 30;
    const UPDATES: usize = 25;
    const KEYS: usize = 400;

    let tree = VersionedMerkleTree::new(MemoryStorage::new());
    let mut state = BTreeMap::new();
    let mut history = Vec::new();

    for number in 0..EPOCHS {
        // The digest picks pseudorandom keys, of which some already exist.
        let updates: BTreeMap<_, _> = (0..UPDATES)
            .map(|index| {
                let digest = sha3_256::digest(format!("{number}/{index}").as_bytes());
                let key = usize::from(u16::from_be_bytes([digest[0], digest[1]])) % KEYS;
                (format!("key-{key}"), ValueHash::from(digest))
            })
            .collect();

        state.extend(updates.clone());
        let (epoch, root) = add(&tree, &updates.into_iter().collect::<Vec<_>>()).await;
        assert_eq!(epoch, Epoch::new(number as u64));
        history.push((epoch, root, state.clone()));
    }

    for (epoch, root, state) in &history {
        assert_eq!(tree.root_hash(*epoch).await.unwrap(), *root);

        let at_once = VersionedMerkleTree::new(MemoryStorage::new());
        let all: Vec<_> = state.clone().into_iter().collect();
        assert_eq!(add(&at_once, &all).await.1, *root);

        for number in 0..KEYS {
            let key = format!("key-{number}");
            let expected = state.get(&key).copied();
            assert_eq!(
                tree.lookup(key.as_bytes(), *epoch).await.unwrap(),
                expected,
                "{key} at {epoch}"
            );

            let proof = tree.prove(key.as_bytes(), *epoch).await.unwrap();
            let proof = Proof::from_bytes(&proof.to_bytes()).unwrap();
            assert_eq!(proof.verify(root, key.as_bytes()), Ok(expected));
        }
    }
}

#[tokio::test]
async fn proof_fails_for_other_root_or_key() {
    let tree = VersionedMerkleTree::new(MemoryStorage::new());
    let (first, old_root) = add(&tree, &numbered(1000)).await;
    let (_, new_root) = add(&tree, &[("key-1".to_owned(), value(2))]).await;
    let proof = tree.prove(b"key-1", first).await.unwrap();

    assert_eq!(proof.verify(&old_root, b"key-1"), Ok(Some(value(1))));
    assert_eq!(
        proof.verify(&new_root, b"key-1"),
        Err(InvalidProofError::RootMismatch)
    );
    assert_eq!(
        proof.verify(&old_root, b"key-2"),
        Err(InvalidProofError::RootMismatch)
    );
}

/// No single changed bit of a proof is accepted.
#[tokio::test]
async fn changed_proof_is_rejected() {
    let tree = VersionedMerkleTree::new(MemoryStorage::new());
    let (epoch, root) = add(&tree, &numbered(300)).await;

    for key in ["key-7", "absent", "absent-2", "absent-3"] {
        let bytes = tree.prove(key.as_bytes(), epoch).await.unwrap().to_bytes();

        for bit in 0..bytes.len() * 8 {
            let mut changed = bytes.clone();
            changed[bit / 8] ^= 1 << (bit % 8);

            let result =
                Proof::from_bytes(&changed).and_then(|proof| proof.verify(&root, key.as_bytes()));
            assert!(result.is_err(), "{key}, bit {bit}");
        }
    }
}

#[tokio::test]
async fn epoch_stores_only_changed_tiles() {
    let storage = OpenStorage::default();
    let tree = VersionedMerkleTree::new(&storage);
    let (first, _) = add(&tree, &numbered(1000)).await;
    assert!(storage.positions(first).len() > 200);

    // One path of tiles for a new value.
    let (second, _) = add(&tree, &[("key-1".to_owned(), value(2))]).await;
    let written = storage.positions(second);
    let slots: BTreeSet<_> = written.iter().map(String::len).collect();
    assert!((2..=3).contains(&written.len()), "{written:?}");
    assert_eq!(slots.len(), written.len(), "one tile per level");
    assert!(written.contains(&"root".to_owned()));

    // Only the root without changes.
    let (third, _) = add(&tree, &[("key-1".to_owned(), value(2))]).await;
    let (fourth, _) = add(&tree, &[]).await;
    for epoch in [third, fourth] {
        assert_eq!(storage.positions(epoch), ["root"]);
        assert_eq!(
            tree.root_hash(epoch).await.unwrap(),
            tree.root_hash(second).await.unwrap()
        );
        assert_eq!(tree.lookup(b"key-1", epoch).await.unwrap(), Some(value(2)));
    }
}

#[tokio::test]
async fn unknown_epoch_is_an_error() {
    let tree = VersionedMerkleTree::new(MemoryStorage::new());
    assert_eq!(tree.latest_epoch().await.unwrap(), None);
    assert!(matches!(
        tree.lookup(b"key-0", Epoch::FIRST).await,
        Err(LookupError::EpochNotFound { latest: None, .. })
    ));

    add(&tree, &numbered(1)).await;
    let next = Epoch::new(1);
    assert!(matches!(
        tree.prove(b"key-0", next).await,
        Err(LookupError::EpochNotFound { requested, latest: Some(Epoch::FIRST) }) if requested == next
    ));
}

#[tokio::test]
async fn second_commit_of_an_epoch_conflicts() {
    let tree = VersionedMerkleTree::new(MemoryStorage::new());
    let ours = tree
        .prepare(latest_root(&tree).await, &[(b"key", value(1))])
        .await
        .unwrap();
    let theirs = tree
        .prepare(latest_root(&tree).await, &[(b"key", value(2))])
        .await
        .unwrap();
    assert_eq!(tree.latest_epoch().await.unwrap(), None);

    tree.commit(theirs).await.unwrap();
    assert!(matches!(
        tree.commit(ours).await,
        Err(CommitError::Conflict {
            epoch: Epoch::FIRST
        })
    ));
    assert_eq!(
        tree.lookup(b"key", Epoch::FIRST).await.unwrap(),
        Some(value(2))
    );
}

#[tokio::test]
async fn duplicate_key_is_rejected() {
    let tree = VersionedMerkleTree::new(MemoryStorage::new());
    let updates: [(&[u8], _); 3] = [(b"a", value(1)), (b"b", value(1)), (b"a", value(1))];

    assert!(matches!(
        tree.prepare(latest_root(&tree).await, &updates).await,
        Err(PrepareError::DuplicateKey { index: 2 })
    ));
}

/// Every record on the path is checked, whether it is missing, cut or replaced.
#[tokio::test]
async fn corrupt_records_are_reported() {
    let storage = OpenStorage::default();
    let tree = VersionedMerkleTree::new(&storage);
    add(&tree, &numbered(1000)).await;
    add(&tree, &numbered(1)).await;

    let original = storage.records.lock().unwrap().clone();
    let child = original
        .keys()
        .find(|(_, position)| !position.as_bytes().is_empty())
        .unwrap()
        .clone();
    // A key below that tile.
    let key = (0..)
        .map(|number| format!("key-{number}"))
        .find(|key| {
            let hash = sha3_256::digest(format!("bitwarden-vmt-v1-key\0{key}").as_bytes());
            hash.starts_with(child.1.as_bytes())
        })
        .unwrap();
    let other = original
        .iter()
        .find(|((_, position), _)| *position > child.1)
        .unwrap()
        .1
        .clone();

    let cut = original[&child][..40].to_vec();
    for replacement in [None, Some(cut), Some(other)] {
        {
            let mut records = storage.records.lock().unwrap();
            match replacement {
                None => records.remove(&child),
                Some(record) => records.insert(child.clone(), record),
            };
        }

        let is_child = |epoch: Epoch, position: &Position| (epoch, position.clone()) == child;
        assert!(matches!(
            tree.lookup(key.as_bytes(), Epoch::FIRST).await,
            Err(LookupError::Corrupt { epoch, position }) if is_child(epoch, &position)
        ));
        assert!(matches!(
            tree.prepare(latest_root(&tree).await, &[(key.as_bytes(), value(1))]).await,
            Err(PrepareError::Corrupt { epoch, position }) if is_child(epoch, &position)
        ));
    }

    *storage.records.lock().unwrap() = original;
    let root = storage
        .records
        .lock()
        .unwrap()
        .keys()
        .find(|(_, position)| position.as_bytes().is_empty())
        .unwrap()
        .clone();
    storage.records.lock().unwrap().remove(&root);
    assert!(matches!(
        tree.root_hash(Epoch::FIRST).await,
        Err(LookupError::Corrupt { epoch: Epoch::FIRST, position }) if position == root.1
    ));
}

/// The futures can run on a multi-threaded server.
#[test]
fn futures_are_send() {
    fn check(_: impl Send) {}
    let tree = VersionedMerkleTree::new(MemoryStorage::new());

    check(tree.lookup(b"", Epoch::FIRST));
    check(tree.prove(b"", Epoch::FIRST));
    check(async {
        let pending = tree.prepare(latest_root(&tree).await, &[]).await.unwrap();
        tree.commit(pending).await.unwrap();
    });
}

#[tokio::test]
async fn epoch_hashes_match_vectors() {
    let tree = VersionedMerkleTree::new(MemoryStorage::new());
    let mut previous_root_hash = EpochHeader::NO_PREVIOUS;

    for (number, updates) in [numbered(1), numbered(3), Vec::new()].iter().enumerate() {
        let updates: Vec<_> = updates
            .iter()
            .map(|(key, value)| (key.as_bytes(), *value))
            .collect();
        let pending = tree
            .prepare(latest_root(&tree).await, &updates)
            .await
            .unwrap();
        let header = pending.header();
        let epoch = tree.commit(pending).await.unwrap();

        assert_eq!(header.epoch, epoch);
        assert_eq!(header.previous_root_hash, previous_root_hash);
        assert_eq!(tree.header(epoch).await.unwrap(), header);
        assert_eq!(
            hex::encode(header.hash().as_bytes()),
            EPOCH_HASH_VECTORS[number]
        );

        previous_root_hash = header.root_hash;
    }
}
