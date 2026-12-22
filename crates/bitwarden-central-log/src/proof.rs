use std::sync::Arc;

use thiserror::Error;

use crate::{
    EntryKey, EntryValue, Lookup, RootHash, SignedEpoch,
    tree::{Node, Side, Tree, TreeInsertError, side},
};

const PRUNED: u8 = 0;
const LEAF: u8 = 1;
const INNER: u8 = 2;

/// The bytes are not the encoding of a pruned tree.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("The proof is malformed")]
pub struct MalformedProofError;

/// A tree in which the parts that do not matter are replaced by their hash. It has the root hash of
/// the complete tree.
///
/// Its answers are only as good as its root: compare [`PrunedTree::root`] with a signed epoch
/// first.
///
/// ```text
///  complete               pruned for C
///
///      N0                      N0
///     /  \                    /  \
///    A    N1       -->   hash(A)  N1
///        /  \                    /  \
///       B    C              hash(B)  C
/// ```
#[derive(Clone, Debug)]
pub struct PrunedTree(Tree);

impl PrunedTree {
    pub(crate) fn new(tree: &Tree, keys: &[EntryKey]) -> Self {
        Self(tree.prune(keys))
    }

    /// Returns the root hash of the complete tree.
    pub fn root(&self) -> RootHash {
        self.0.root()
    }

    /// Looks up a key in the complete tree.
    pub fn get(&self, key: &EntryKey) -> Lookup {
        self.0.get(key)
    }

    /// Returns the root hash of the complete tree after adding `entries`.
    pub(crate) fn root_after(
        &self,
        entries: &[(EntryKey, EntryValue)],
    ) -> Result<RootHash, TreeInsertError> {
        let mut tree = self.0.clone();
        for (key, value) in entries {
            tree.insert(*key, *value)?;
        }
        Ok(tree.root())
    }

    /// Encodes the nodes in preorder. Each starts with its kind:
    ///
    /// ```text
    ///  pruned: 0 || hash
    ///  leaf:   1 || key || value
    ///  inner:  2 || bit, followed by the left and the right side
    /// ```
    ///
    /// The empty tree is encoded as nothing.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut remaining: Vec<&Arc<Node>> = self.0.top().into_iter().collect();

        while let Some(node) = remaining.pop() {
            match node.as_ref() {
                Node::Pruned { hash } => {
                    bytes.push(PRUNED);
                    bytes.extend(hash);
                }
                Node::Leaf { key, value, .. } => {
                    bytes.push(LEAF);
                    bytes.extend(key.as_bytes());
                    bytes.extend(value.as_bytes());
                }
                Node::Inner {
                    bit, left, right, ..
                } => {
                    bytes.extend([INNER, *bit]);
                    remaining.extend([right, left]);
                }
            }
        }
        bytes
    }

    /// Decodes a tree. Fails if a node is not where its key belongs.
    pub fn from_bytes(mut bytes: &[u8]) -> Result<Self, MalformedProofError> {
        if bytes.is_empty() {
            return Ok(Self(Tree::default()));
        }

        // Inner nodes that miss a side. Each tests a later bit than the one before, so there are at
        // most 256.
        let mut open: Vec<OpenNode> = Vec::new();
        loop {
            let mut node = match take::<1>(&mut bytes)? {
                [PRUNED] => Node::Pruned {
                    hash: take(&mut bytes)?,
                },
                [LEAF] => {
                    let key = EntryKey::from_bytes(take(&mut bytes)?);
                    if !open.iter().all(|parent| parent.accepts(&key)) {
                        return Err(MalformedProofError);
                    }
                    Node::leaf(key, EntryValue::from_bytes(take(&mut bytes)?))
                }
                [INNER] => {
                    let [bit] = take(&mut bytes)?;
                    if open.last().is_some_and(|parent| parent.bit >= bit) {
                        return Err(MalformedProofError);
                    }
                    open.push(OpenNode { bit, left: None });
                    continue;
                }
                _ => return Err(MalformedProofError),
            };

            // Completes every inner node that ends with this node.
            loop {
                let Some(parent) = open.pop() else {
                    if !bytes.is_empty() {
                        return Err(MalformedProofError);
                    }
                    return Ok(Self(Tree::new(Some(Arc::new(node)))));
                };

                let Some(left) = parent.left else {
                    open.push(OpenNode {
                        bit: parent.bit,
                        left: Some(Arc::new(node)),
                    });
                    break;
                };
                node = Node::inner(parent.bit, left, Arc::new(node));
            }
        }
    }
}

/// An inner node of which not all sides were decoded.
struct OpenNode {
    bit: u8,
    left: Option<Arc<Node>>,
}

impl OpenNode {
    /// Returns whether a key belongs on the side that is decoded next.
    fn accepts(&self, key: &EntryKey) -> bool {
        let next = match self.left {
            None => Side::Left,
            Some(_) => Side::Right,
        };
        side(key, self.bit) == next
    }
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], MalformedProofError> {
    let (taken, rest) = bytes.split_first_chunk().ok_or(MalformedProofError)?;
    *bytes = rest;
    Ok(*taken)
}

/// What a server shows a client: the latest signed epoch, and the part of its tree that holds the
/// keys the client asked for.
#[derive(Clone, Debug)]
pub struct EpochProof {
    /// The epoch.
    pub epoch: SignedEpoch,
    /// A part of the tree of the epoch.
    pub tree: PrunedTree,
}

impl PartialEq for EpochProof {
    fn eq(&self, other: &Self) -> bool {
        self.epoch == other.epoch && self.tree.to_bytes() == other.tree.to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha8Rng;

    use super::*;
    use crate::hash::HASH_SIZE;

    const VALUE: EntryValue = EntryValue::from_bytes([7; HASH_SIZE]);
    const STACK_SIZE: usize = 512 * 1024;

    fn random_tree(rng: &mut ChaCha8Rng, count: usize) -> (Tree, Vec<EntryKey>) {
        let mut tree = Tree::default();
        let keys: Vec<_> = (0..count)
            .map(|_| EntryKey::from_bytes(rng.random()))
            .collect();
        for key in &keys {
            tree.insert(*key, VALUE).unwrap();
        }
        (tree, keys)
    }

    /// Returns a tree in which the zero key is below 256 nodes.
    fn deepest_tree() -> (Tree, Vec<EntryKey>) {
        let mut keys = vec![EntryKey::from_bytes([0; HASH_SIZE])];
        keys.extend((0..=u8::MAX).map(|bit| {
            let mut bytes = [0; HASH_SIZE];
            bytes[usize::from(bit / 8)] = 0x80 >> (bit % 8);
            EntryKey::from_bytes(bytes)
        }));

        let mut tree = Tree::default();
        for key in &keys {
            tree.insert(*key, VALUE).unwrap();
        }
        (tree, keys)
    }

    #[test]
    fn round_trips() {
        let mut rng = ChaCha8Rng::seed_from_u64(1);

        for size in [0, 1, 2, 100] {
            let (tree, keys) = random_tree(&mut rng, size);
            for covered in [&keys[..], &keys[..size / 2], &[]] {
                let pruned = PrunedTree::new(&tree, covered);
                let decoded = PrunedTree::from_bytes(&pruned.to_bytes()).unwrap();

                assert_eq!(decoded.root(), tree.root());
                assert_eq!(decoded.to_bytes(), pruned.to_bytes());
                for key in covered {
                    assert_eq!(decoded.get(key), Lookup::Present(VALUE));
                }
            }
        }
    }

    #[test]
    fn handles_the_deepest_tree() {
        let run = || {
            let (tree, keys) = deepest_tree();
            let bytes = PrunedTree::new(&tree, &keys[..1]).to_bytes();
            let decoded = PrunedTree::from_bytes(&bytes).unwrap();

            assert_eq!(decoded.root(), tree.root());
            assert_eq!(decoded.get(&keys[0]), Lookup::Present(VALUE));
        };

        std::thread::Builder::new()
            .stack_size(STACK_SIZE)
            .spawn(run)
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn every_bit_matters() {
        let mut rng = ChaCha8Rng::seed_from_u64(2);
        let (tree, keys) = random_tree(&mut rng, 50);
        let bytes = PrunedTree::new(&tree, &keys[..2]).to_bytes();

        for position in 0..bytes.len() * 8 {
            let mut changed = bytes.clone();
            changed[position / 8] ^= 1 << (position % 8);

            let is_same_tree =
                PrunedTree::from_bytes(&changed).is_ok_and(|decoded| decoded.root() == tree.root());
            assert!(!is_same_tree, "bit {position}");
        }
    }

    #[test]
    fn rejects_other_lengths() {
        let mut rng = ChaCha8Rng::seed_from_u64(3);
        let (tree, keys) = random_tree(&mut rng, 10);
        let bytes = PrunedTree::new(&tree, &keys[..1]).to_bytes();

        for length in 1..bytes.len() {
            assert!(PrunedTree::from_bytes(&bytes[..length]).is_err());
        }
        assert!(PrunedTree::from_bytes(&[&bytes[..], &[0]].concat()).is_err());
    }

    #[test]
    fn rejects_misplaced_nodes() {
        let leaf = |first: u8| {
            let mut bytes = vec![LEAF, first];
            bytes.resize(1 + 2 * HASH_SIZE, 0);
            bytes
        };
        let is_ok = |parts: &[&[u8]]| PrunedTree::from_bytes(&parts.concat()).is_ok();

        assert!(is_ok(&[&[INNER, 0], &leaf(0x00), &leaf(0x80)]));
        // The sides are swapped.
        assert!(!is_ok(&[&[INNER, 0], &leaf(0x80), &leaf(0x00)]));
        // Both keys are on the left side.
        assert!(!is_ok(&[&[INNER, 0], &leaf(0x00), &leaf(0x40)]));

        let below = |bit| [&[INNER, bit][..], &leaf(0x00), &leaf(0x40)].concat();
        assert!(is_ok(&[&[INNER, 0], &below(1), &leaf(0x80)]));
        // A node tests a bit that a node above it tested.
        assert!(!is_ok(&[&[INNER, 1], &below(1), &leaf(0x40)]));
        assert!(!is_ok(&[&[INNER, 2], &below(1), &leaf(0x20)]));
    }

    #[test]
    fn random_bytes_do_not_panic() {
        let mut rng = ChaCha8Rng::seed_from_u64(4);

        for _ in 0..20_000 {
            let length = rng.random_range(0..400);
            let bytes: Vec<u8> = (0..length)
                .map(|_| match rng.random_range(0..3) {
                    0 => rng.random(),
                    _ => rng.random_range(0..4),
                })
                .collect();
            let _ = PrunedTree::from_bytes(&bytes);
        }
    }
}
