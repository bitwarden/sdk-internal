//! Checks the test vectors for implementations of the formats in the README.
//!
//! The vectors were computed with a separate Python implementation.

#![allow(clippy::unwrap_used)]

use std::{collections::BTreeMap, convert::Infallible, sync::Mutex};

use bitwarden_crypto_primitives::sha3_256;
use bitwarden_versioned_merkle_tree::{
    Epoch, EpochHeader, InvalidProofError, MemoryStorage, Position, Proof, RootHash, Storage,
    ValueHash, VersionedMerkleTree, WriteError,
};
use serde::{Deserialize, Deserializer, de::Error};

const HASHES: &str = include_str!("vectors/hashes.json");
const ROOTS: &str = include_str!("vectors/roots.json");
const EPOCHS: &str = include_str!("vectors/epochs.json");
const PROOFS: &str = include_str!("vectors/proofs.json");

/// Start of the entries in a stored tile, after the version and two bitmaps.
const ENTRIES_AT: usize = 1 + 32 + 32;

/// Bytes, written as hex.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hex(Vec<u8>);

impl<'de> Deserialize<'de> for Hex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        hex::decode(text).map(Self).map_err(D::Error::custom)
    }
}

impl Hex {
    fn hash<T: From<[u8; 32]>>(&self) -> T {
        <[u8; 32]>::try_from(&self.0[..]).unwrap().into()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    key: Hex,
    value_hash: Hex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Hashes {
    empty: Hex,
    keys: Vec<KeyHash>,
    leaf: Leaf,
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyHash {
    key: Hex,
    key_hash: Hex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Leaf {
    key: Hex,
    key_hash: Hex,
    value_hash: Hex,
    hash: Hex,
}

#[derive(Deserialize)]
struct Node {
    left: Hex,
    right: Hex,
    hash: Hex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Roots {
    by_count: Vec<CountRoot>,
    shared_prefixes: SharedPrefixes,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CountRoot {
    count: usize,
    root_hash: Hex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SharedPrefixes {
    entries: Vec<Entry>,
    root_hash: Hex,
}

#[derive(Deserialize)]
struct Epochs {
    epochs: Vec<EpochVector>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EpochVector {
    description: String,
    updates: Vec<Entry>,
    header: Header,
    epoch_hash: Hex,
    records: Vec<Record>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Header {
    epoch: u64,
    root_hash: Hex,
    previous_root_hash: Hex,
}

#[derive(Deserialize)]
struct Record {
    position: String,
    record: Hex,
}

#[derive(Deserialize)]
struct Proofs {
    valid: Vec<ValidProof>,
    invalid: Vec<RejectedProof>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ValidProof {
    description: String,
    tree: TreeVector,
    key: Hex,
    root_hash: Hex,
    proof: Hex,
    value_hash: Option<Hex>,
}

/// Tree in `roots.json` that a proof is from.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum TreeVector {
    Count(usize),
    Entries(EntriesVector),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum EntriesVector {
    SharedPrefixes,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RejectedProof {
    description: String,
    key: Hex,
    root_hash: Hex,
    proof: Hex,
    error: ProofError,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum ProofError {
    Malformed,
    RootMismatch,
    MisplacedLeaf,
}

impl From<InvalidProofError> for ProofError {
    fn from(error: InvalidProofError) -> Self {
        match error {
            InvalidProofError::Malformed => Self::Malformed,
            InvalidProofError::RootMismatch => Self::RootMismatch,
            InvalidProofError::MisplacedLeaf => Self::MisplacedLeaf,
        }
    }
}

type Records = BTreeMap<String, Vec<u8>>;

/// Keeps the records of each epoch by the name of their position.
#[derive(Default)]
struct NamedStorage {
    epochs: Mutex<Vec<Records>>,
}

impl Storage for &NamedStorage {
    type Error = Infallible;

    async fn latest_epoch(&self) -> Result<Option<Epoch>, Infallible> {
        let count = self.epochs.lock().unwrap().len() as u64;
        Ok(count.checked_sub(1).map(Epoch::new))
    }

    async fn read(&self, epoch: Epoch, position: &Position) -> Result<Option<Vec<u8>>, Infallible> {
        let epochs = self.epochs.lock().unwrap();
        let records = epochs.get(epoch.number() as usize);
        Ok(records.and_then(|records| records.get(&position.to_string()).cloned()))
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<Infallible>> {
        let mut epochs = self.epochs.lock().unwrap();
        assert_eq!(epoch.number() as usize, epochs.len());

        epochs.push(
            records
                .into_iter()
                .map(|(position, record)| (position.to_string(), record))
                .collect(),
        );
        Ok(())
    }
}

/// Entries of the rule in `roots.json`.
fn numbered(count: usize) -> Vec<Entry> {
    (0..count)
        .map(|number| Entry {
            key: Hex(format!("key-{number}").into_bytes()),
            value_hash: Hex(sha3_256::digest(format!("value-{number}").as_bytes()).to_vec()),
        })
        .collect()
}

/// Root hash of the newest epoch, for tests that trust the storage.
async fn latest_root<S: Storage>(tree: &VersionedMerkleTree<S>) -> RootHash {
    match tree.latest_epoch().await.unwrap() {
        Some(latest) => tree.root_hash(latest).await.unwrap(),
        None => EpochHeader::NO_PREVIOUS,
    }
}

async fn add<S: Storage>(tree: &VersionedMerkleTree<S>, entries: &[Entry]) -> EpochHeader {
    let updates: Vec<(&[u8], ValueHash)> = entries
        .iter()
        .map(|entry| (&entry.key.0[..], entry.value_hash.hash()))
        .collect();
    let pending = tree
        .prepare(latest_root(tree).await, &updates)
        .await
        .unwrap();
    let header = pending.header();
    tree.commit(pending).await.unwrap();
    header
}

/// `H(domain, x)` of the README.
fn tagged(domain: &str, parts: &[&Hex]) -> Hex {
    let mut input = format!("bitwarden-vmt-v1-{domain}\0").into_bytes();
    for part in parts {
        input.extend_from_slice(&part.0);
    }

    Hex(sha3_256::digest(&input).to_vec())
}

#[tokio::test]
async fn hashes() {
    let vectors: Hashes = serde_json::from_str(HASHES).unwrap();
    assert!(!vectors.keys.is_empty());
    assert_eq!(vectors.nodes.len(), 8, "levels of a tile");

    // The root of a tree without keys is the empty hash.
    let tree = VersionedMerkleTree::new(MemoryStorage::new());
    assert_eq!(add(&tree, &[]).await.root_hash, vectors.empty.hash());

    // The only leaf of a tree is stored with its key hash.
    for vector in &vectors.keys {
        let storage = NamedStorage::default();
        let entry = Entry {
            key: vector.key.clone(),
            value_hash: vectors.leaf.value_hash.clone(),
        };
        add(&VersionedMerkleTree::new(&storage), &[entry]).await;

        let expected = [&vector.key_hash.0[..], &vectors.leaf.value_hash.0].concat();
        assert_eq!(
            storage.epochs.lock().unwrap()[0]["root"][ENTRIES_AT..][..expected.len()],
            expected
        );
    }

    // Leaf and node hashes are not public. The path from the leaf ends at the root hash.
    let leaf = &vectors.leaf;
    assert_eq!(tagged("key", &[&leaf.key]), leaf.key_hash);
    assert_eq!(
        tagged("leaf", &[&leaf.key_hash, &leaf.value_hash]),
        leaf.hash
    );

    let mut child = &leaf.hash;
    for node in &vectors.nodes {
        assert!(node.left == *child || node.right == *child);
        assert_eq!(tagged("node", &[&node.left, &node.right]), node.hash);
        child = &node.hash;
    }

    let entry = Entry {
        key: leaf.key.clone(),
        value_hash: leaf.value_hash.clone(),
    };
    let tree = VersionedMerkleTree::new(MemoryStorage::new());
    assert_eq!(add(&tree, &[entry]).await.root_hash, child.hash());
}

#[tokio::test]
async fn roots() {
    let vectors: Roots = serde_json::from_str(ROOTS).unwrap();
    assert!(!vectors.by_count.is_empty());
    assert!(!vectors.shared_prefixes.entries.is_empty());

    for vector in &vectors.by_count {
        let tree = VersionedMerkleTree::new(MemoryStorage::new());
        let header = add(&tree, &numbered(vector.count)).await;
        assert_eq!(
            header.root_hash,
            vector.root_hash.hash(),
            "{} entries",
            vector.count
        );
    }

    let tree = VersionedMerkleTree::new(MemoryStorage::new());
    let header = add(&tree, &vectors.shared_prefixes.entries).await;
    assert_eq!(header.root_hash, vectors.shared_prefixes.root_hash.hash());
}

#[tokio::test]
async fn epochs() {
    let vectors: Epochs = serde_json::from_str(EPOCHS).unwrap();
    assert!(!vectors.epochs.is_empty());

    let storage = NamedStorage::default();
    let tree = VersionedMerkleTree::new(&storage);
    for vector in &vectors.epochs {
        let header = add(&tree, &vector.updates).await;
        let expected = EpochHeader {
            epoch: Epoch::new(vector.header.epoch),
            root_hash: vector.header.root_hash.hash(),
            previous_root_hash: vector.header.previous_root_hash.hash(),
        };
        assert_eq!(header, expected, "{}", vector.description);
        assert_eq!(
            header.hash(),
            vector.epoch_hash.hash(),
            "{}",
            vector.description
        );

        let records: Records = vector
            .records
            .iter()
            .map(|record| (record.position.clone(), record.record.0.clone()))
            .collect();
        let stored = &storage.epochs.lock().unwrap()[vector.header.epoch as usize];
        assert_eq!(*stored, records, "{}", vector.description);
    }

    // Every epoch can be read from the stored records.
    let mut state = BTreeMap::new();
    for vector in &vectors.epochs {
        for update in &vector.updates {
            state.insert(&update.key.0, update.value_hash.hash::<ValueHash>());
        }

        for key in vectors.epochs.iter().flat_map(|vector| &vector.updates) {
            let key = &key.key.0;
            let found = tree.lookup(key, Epoch::new(vector.header.epoch)).await;
            assert_eq!(
                found.unwrap(),
                state.get(key).copied(),
                "{}",
                vector.description
            );
        }
    }
}

#[tokio::test]
async fn valid_proofs() {
    let vectors: Proofs = serde_json::from_str(PROOFS).unwrap();
    let roots: Roots = serde_json::from_str(ROOTS).unwrap();
    assert!(!vectors.valid.is_empty());

    for vector in &vectors.valid {
        let root: RootHash = vector.root_hash.hash();
        let expected = vector.value_hash.as_ref().map(Hex::hash);
        let proof = Proof::from_bytes(&vector.proof.0).unwrap();
        assert_eq!(
            proof.verify(&root, &vector.key.0),
            Ok(expected),
            "{}",
            vector.description
        );

        let entries = match &vector.tree {
            TreeVector::Count(count) => numbered(*count),
            TreeVector::Entries(EntriesVector::SharedPrefixes) => {
                roots.shared_prefixes.entries.clone()
            }
        };
        let tree = VersionedMerkleTree::new(MemoryStorage::new());
        let header = add(&tree, &entries).await;
        assert_eq!(header.root_hash, root, "{}", vector.description);

        let proof = tree.prove(&vector.key.0, header.epoch).await.unwrap();
        assert_eq!(
            hex::encode(proof.to_bytes()),
            hex::encode(&vector.proof.0),
            "{}",
            vector.description
        );
    }
}

#[test]
fn invalid_proofs() {
    let vectors: Proofs = serde_json::from_str(PROOFS).unwrap();
    assert!(!vectors.invalid.is_empty());

    for vector in &vectors.invalid {
        let result = Proof::from_bytes(&vector.proof.0)
            .and_then(|proof| proof.verify(&vector.root_hash.hash(), &vector.key.0));
        assert_eq!(
            result.map_err(ProofError::from),
            Err(vector.error),
            "{}",
            vector.description
        );
    }
}
