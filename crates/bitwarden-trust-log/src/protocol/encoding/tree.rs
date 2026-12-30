//! The Merkle tree of the central log.

use std::sync::Arc;

use super::{
    cbor::encode,
    domain::{HashDomain, hash},
    message::actor_wire,
};
use crate::protocol::{
    HASH_SIZE, Suite,
    central::{EntryKey, EntryValue, Node, RootHash, Side, Tree, side},
    log::{ActorId, LinkHash},
};

const PRUNED: u8 = 0;
const LEAF: u8 = 1;
const INNER: u8 = 2;

/// Returns the key of a link in the central log.
pub fn entry_key<S: Suite>(actor: ActorId, sequence: u64) -> EntryKey {
    let encoded = encode(&(actor_wire(actor), sequence));
    EntryKey::from_bytes(hash::<S>(HashDomain::CentralLogEntry, &[&encoded]))
}

/// Returns the value of a link in the central log.
pub fn entry_value(link: LinkHash) -> EntryValue {
    EntryValue::from_bytes(*link.as_bytes())
}

pub(crate) fn empty_tree_hash<S: Suite>() -> RootHash {
    RootHash::from_bytes(hash::<S>(HashDomain::EmptyTree, &[]))
}

pub(crate) fn leaf_hash<S: Suite>(key: &EntryKey, value: &EntryValue) -> [u8; HASH_SIZE] {
    hash::<S>(HashDomain::Leaf, &[key.as_bytes(), value.as_bytes()])
}

pub(crate) fn inner_node_hash<S: Suite>(
    bit: u8,
    left: &[u8; HASH_SIZE],
    right: &[u8; HASH_SIZE],
) -> [u8; HASH_SIZE] {
    hash::<S>(HashDomain::Node, &[&[bit], left, right])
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
pub(crate) fn encode_tree<S: Suite>(tree: &Tree<S>) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut remaining: Vec<&Arc<Node>> = tree.top().into_iter().collect();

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

/// Decodes a tree. Returns `None` if a node is not where its key belongs.
pub(crate) fn decode_tree<S: Suite>(mut bytes: &[u8]) -> Option<Tree<S>> {
    if bytes.is_empty() {
        return Some(Tree::default());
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
                    return None;
                }
                Node::leaf::<S>(key, EntryValue::from_bytes(take(&mut bytes)?))
            }
            [INNER] => {
                let [bit] = take(&mut bytes)?;
                if open.last().is_some_and(|parent| parent.bit >= bit) {
                    return None;
                }
                open.push(OpenNode { bit, left: None });
                continue;
            }
            _ => return None,
        };

        // Completes every inner node that ends with this node.
        loop {
            let Some(parent) = open.pop() else {
                if !bytes.is_empty() {
                    return None;
                }
                return Some(Tree::new(Some(Arc::new(node))));
            };

            let Some(left) = parent.left else {
                open.push(OpenNode {
                    bit: parent.bit,
                    left: Some(Arc::new(node)),
                });
                break;
            };
            node = Node::inner::<S>(parent.bit, left, Arc::new(node));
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

fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let (taken, rest) = bytes.split_first_chunk()?;
    *bytes = rest;
    Some(*taken)
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha8Rng;

    use super::*;
    use crate::{
        Bitwarden,
        protocol::central::{self, Lookup},
    };

    type Tree = central::Tree<Bitwarden>;
    type PrunedTree = central::PrunedTree<Bitwarden>;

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
