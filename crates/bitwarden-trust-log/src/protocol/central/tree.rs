//! An insert-only binary tree over entry keys.
//!
//! An inner node stores the first bit in which the keys below it differ. Keys with a zero there are
//! on its left side:
//!
//! ```text
//!            bit 0
//!           /     \
//!       A (0…)    bit 1
//!                /     \
//!           bit 2      D (11…)
//!          /     \
//!     B (100…)   C (101…)
//! ```
//!
//! Following the bits of any key ends at one leaf. The key is in the tree if that leaf has it.
//! Ref: <https://cr.yp.to/critbit.html>

use std::{marker::PhantomData, sync::Arc};

use super::{EntryKey, EntryValue, RootHash};
use crate::protocol::{
    HASH_SIZE, Suite,
    encoding::{empty_tree_hash, inner_node_hash, leaf_hash},
};

/// What a tree says about a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The key is in the tree, with this value.
    Present(EntryValue),
    /// The key is not in the tree.
    Absent,
    /// The part of the tree that holds the key was left out.
    NotCovered,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TreeInsertError {
    /// The key is in the tree.
    Exists,
    /// The part of the tree that holds the key was left out.
    NotCovered,
}

/// The side of an inner node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    Left,
    Right,
}

#[derive(Debug)]
pub(crate) enum Node {
    Leaf {
        key: EntryKey,
        value: EntryValue,
        hash: [u8; HASH_SIZE],
    },
    Inner {
        bit: u8,
        left: Arc<Node>,
        right: Arc<Node>,
        hash: [u8; HASH_SIZE],
    },
    /// A part of the tree that was left out.
    Pruned { hash: [u8; HASH_SIZE] },
}

impl Node {
    pub(crate) fn leaf<S: Suite>(key: EntryKey, value: EntryValue) -> Self {
        Self::Leaf {
            key,
            value,
            hash: leaf_hash::<S>(&key, &value),
        }
    }

    pub(crate) fn inner<S: Suite>(bit: u8, left: Arc<Node>, right: Arc<Node>) -> Self {
        let hash = inner_node_hash::<S>(bit, left.hash(), right.hash());

        Self::Inner {
            bit,
            left,
            right,
            hash,
        }
    }

    fn hash(&self) -> &[u8; HASH_SIZE] {
        match self {
            Node::Leaf { hash, .. } | Node::Inner { hash, .. } | Node::Pruned { hash } => hash,
        }
    }
}

/// A tree, of which parts can be left out. A clone shares its nodes with the original.
#[derive(Clone, Debug)]
pub(crate) struct Tree<S>(Option<Arc<Node>>, PhantomData<S>);

impl<S> Default for Tree<S> {
    fn default() -> Self {
        Self(None, PhantomData)
    }
}

impl<S: Suite> Tree<S> {
    pub(crate) fn new(top: Option<Arc<Node>>) -> Self {
        Self(top, PhantomData)
    }

    pub(crate) fn top(&self) -> Option<&Arc<Node>> {
        self.0.as_ref()
    }

    pub(crate) fn root(&self) -> RootHash {
        match &self.0 {
            Some(node) => RootHash::from_bytes(*node.hash()),
            None => empty_tree_hash::<S>(),
        }
    }

    pub(crate) fn get(&self, key: &EntryKey) -> Lookup {
        let Some(top) = &self.0 else {
            return Lookup::Absent;
        };

        let mut node = top;
        loop {
            match node.as_ref() {
                Node::Inner {
                    bit, left, right, ..
                } => {
                    node = match side(key, *bit) {
                        Side::Left => left,
                        Side::Right => right,
                    };
                }
                Node::Leaf {
                    key: found, value, ..
                } if found == key => return Lookup::Present(*value),
                Node::Leaf { .. } => return Lookup::Absent,
                Node::Pruned { .. } => return Lookup::NotCovered,
            }
        }
    }

    /// Adds an entry. The tree is unchanged if an error is returned.
    pub(crate) fn insert(
        &mut self,
        key: EntryKey,
        value: EntryValue,
    ) -> Result<(), TreeInsertError> {
        let leaf = Arc::new(Node::leaf::<S>(key, value));
        let Some(top) = &self.0 else {
            self.0 = Some(leaf);
            return Ok(());
        };

        // The inner nodes on the way to the leaf that is closest to the key.
        let mut path: Vec<(u8, &Arc<Node>, &Arc<Node>)> = Vec::new();
        let mut node = top;
        let closest = loop {
            match node.as_ref() {
                Node::Inner {
                    bit, left, right, ..
                } => {
                    path.push((*bit, left, right));
                    node = match side(&key, *bit) {
                        Side::Left => left,
                        Side::Right => right,
                    };
                }
                Node::Leaf { key, .. } => break key,
                Node::Pruned { .. } => return Err(TreeInsertError::NotCovered),
            }
        };
        let split = first_difference(&key, closest).ok_or(TreeInsertError::Exists)?;

        // The new node goes below every node that tests an earlier bit.
        let depth = path.partition_point(|(bit, ..)| *bit < split);
        let displaced = match path[..depth].last() {
            None => top,
            Some((bit, left, right)) => match side(&key, *bit) {
                Side::Left => left,
                Side::Right => right,
            },
        };
        let mut updated = match side(&key, split) {
            Side::Left => Arc::new(Node::inner::<S>(split, leaf, displaced.clone())),
            Side::Right => Arc::new(Node::inner::<S>(split, displaced.clone(), leaf)),
        };
        for (bit, left, right) in path[..depth].iter().rev() {
            updated = Arc::new(match side(&key, *bit) {
                Side::Left => Node::inner::<S>(*bit, updated, (*right).clone()),
                Side::Right => Node::inner::<S>(*bit, (*left).clone(), updated),
            });
        }

        self.0 = Some(updated);
        Ok(())
    }

    /// Leaves out every part of the tree that is not needed to look up or insert `keys`.
    pub(crate) fn prune(&self, keys: &[EntryKey]) -> Self {
        let keys: Vec<&EntryKey> = keys.iter().collect();
        Self::new(self.0.as_ref().map(|node| prune(node, keys)))
    }
}

// Recurses at most once per bit of a key.
fn prune(node: &Arc<Node>, keys: Vec<&EntryKey>) -> Arc<Node> {
    if keys.is_empty() {
        return Arc::new(Node::Pruned { hash: *node.hash() });
    }

    let Node::Inner {
        bit,
        left,
        right,
        hash,
    } = node.as_ref()
    else {
        return node.clone();
    };
    let (left_keys, right_keys) = keys
        .into_iter()
        .partition(|key| side(key, *bit) == Side::Left);

    Arc::new(Node::Inner {
        bit: *bit,
        left: prune(left, left_keys),
        right: prune(right, right_keys),
        hash: *hash,
    })
}

/// Returns the side of a node that tests `bit` on which `key` belongs. Bit 0 is the most
/// significant bit of the first byte.
pub(crate) fn side(key: &EntryKey, bit: u8) -> Side {
    let byte = key.as_bytes()[usize::from(bit / 8)];

    if byte & (0x80 >> (bit % 8)) == 0 {
        Side::Left
    } else {
        Side::Right
    }
}

/// Returns the first bit in which two keys differ. `None` if they are equal.
fn first_difference(a: &EntryKey, b: &EntryKey) -> Option<u8> {
    (0..=u8::MAX).find(|bit| side(a, *bit) != side(b, *bit))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rand::{RngExt, SeedableRng, seq::SliceRandom};
    use rand_chacha::ChaCha8Rng;

    use super::*;
    use crate::Bitwarden;

    type Tree = super::Tree<Bitwarden>;

    const VALUE: EntryValue = EntryValue::from_bytes([7; HASH_SIZE]);

    // Computed with Python's hashlib.
    const ROOT_EMPTY: &str = "0be52aa442d691533275511887e61b9641c05b80f423a8181604aded4e7caa61";
    const ROOT_ONE: &str = "6cdc18f8f5529aef92ce44483951281450b905e4cc8168a7a032fce6b22b9096";
    const ROOT_FOUR: &str = "3e98f3828a39f74310971c97782866dcbf41375de822d84e882df3b3cdbaadf8";

    fn random_entries(rng: &mut ChaCha8Rng, count: usize) -> Vec<(EntryKey, EntryValue)> {
        (0..count)
            .map(|_| {
                (
                    EntryKey::from_bytes(rng.random()),
                    EntryValue::from_bytes(rng.random()),
                )
            })
            .collect()
    }

    fn build(entries: &[(EntryKey, EntryValue)]) -> Tree {
        let mut tree = Tree::default();
        for (key, value) in entries {
            tree.insert(*key, *value).unwrap();
        }
        tree
    }

    /// Returns a key whose first set bit is `bit`.
    fn single_bit(bit: u8) -> EntryKey {
        let mut bytes = [0; HASH_SIZE];
        bytes[usize::from(bit / 8)] = 0x80 >> (bit % 8);
        EntryKey::from_bytes(bytes)
    }

    #[test]
    fn answers_like_a_map() {
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        let mut tree = Tree::default();
        let mut map = BTreeMap::new();

        for (key, value) in random_entries(&mut rng, 500) {
            // Neighbours of present keys share a long prefix with them.
            let mut neighbour = *key.as_bytes();
            neighbour[rng.random_range(0..HASH_SIZE)] ^= 1 << rng.random_range(0..8);
            let neighbour = EntryKey::from_bytes(neighbour);
            assert_eq!(tree.get(&neighbour), Lookup::Absent);

            for key in [key, neighbour] {
                assert_eq!(tree.get(&key), Lookup::Absent);
                tree.insert(key, value).unwrap();
                map.insert(key, value);
            }
        }

        for (key, value) in &map {
            assert_eq!(tree.get(key), Lookup::Present(*value));
        }
    }

    #[test]
    fn root_does_not_depend_on_order() {
        let mut rng = ChaCha8Rng::seed_from_u64(2);
        let mut entries = random_entries(&mut rng, 100);
        entries.extend((0..=u8::MAX).map(|bit| (single_bit(bit), VALUE)));
        let root = build(&entries).root();

        for _ in 0..10 {
            entries.shuffle(&mut rng);
            assert_eq!(build(&entries).root(), root);
        }
    }

    #[test]
    fn root_covers_every_entry() {
        let mut rng = ChaCha8Rng::seed_from_u64(3);
        let entries = random_entries(&mut rng, 20);
        let root = build(&entries).root();

        for position in 0..entries.len() {
            let mut missing = entries.clone();
            missing.remove(position);
            assert_ne!(build(&missing).root(), root);

            let mut changed = entries.clone();
            changed[position].1 = VALUE;
            assert_ne!(build(&changed).root(), root);
        }
    }

    #[test]
    fn entries_cannot_be_replaced() {
        let mut rng = ChaCha8Rng::seed_from_u64(4);
        let entries = random_entries(&mut rng, 20);
        let mut tree = build(&entries);
        let root = tree.root();

        for (key, _) in &entries {
            assert_eq!(tree.insert(*key, VALUE), Err(TreeInsertError::Exists));
        }
        assert_eq!(tree.root(), root);
    }

    #[test]
    fn older_versions_stay_intact() {
        let mut rng = ChaCha8Rng::seed_from_u64(5);
        let entries = random_entries(&mut rng, 40);
        let old = build(&entries[..20]);
        let root = old.root();

        let mut new = old.clone();
        for (key, value) in &entries[20..] {
            new.insert(*key, *value).unwrap();
        }

        assert_eq!(old.root(), root);
        assert_eq!(old.get(&entries[20].0), Lookup::Absent);
    }

    #[test]
    fn pruned_trees_keep_answers() {
        let mut rng = ChaCha8Rng::seed_from_u64(6);
        let entries = random_entries(&mut rng, 200);
        let absent = random_entries(&mut rng, 20);
        let tree = build(&entries);

        for (key, _) in entries.iter().chain(&absent) {
            let pruned = tree.prune(&[*key]);
            assert_eq!(pruned.root(), tree.root());
            assert_eq!(pruned.get(key), tree.get(key));
        }

        let pruned = tree.prune(&[entries[0].0]);
        let covered = entries
            .iter()
            .filter(|(key, _)| pruned.get(key) != Lookup::NotCovered);
        assert_eq!(covered.count(), 1);
        assert_eq!(tree.prune(&[]).get(&entries[0].0), Lookup::NotCovered);
    }

    #[test]
    fn inserts_into_pruned_tree() {
        let mut rng = ChaCha8Rng::seed_from_u64(7);
        let mut entries = random_entries(&mut rng, 300);
        entries.extend((0..=u8::MAX).map(|bit| (single_bit(bit), VALUE)));
        entries.shuffle(&mut rng);

        for size in [0, 1, 2, 10, 500] {
            let (old, new) = entries.split_at(size);
            let mut tree = build(old);
            let keys: Vec<_> = new.iter().map(|(key, _)| *key).collect();
            let mut pruned = tree.prune(&keys);

            for (key, value) in new {
                tree.insert(*key, *value).unwrap();
                pruned.insert(*key, *value).unwrap();
                assert_eq!(pruned.root(), tree.root());
            }
        }
    }

    #[test]
    fn rejects_insert_if_left_out() {
        let mut rng = ChaCha8Rng::seed_from_u64(8);
        let entries = random_entries(&mut rng, 20);
        let mut pruned = build(&entries).prune(&[]);

        assert_eq!(
            pruned.insert(EntryKey::from_bytes(rng.random()), VALUE),
            Err(TreeInsertError::NotCovered)
        );
    }

    #[test]
    fn root_vectors() {
        let key = |first: u8| {
            let mut bytes = [0; HASH_SIZE];
            bytes[0] = first;
            EntryKey::from_bytes(bytes)
        };
        let entry = |first: u8| (key(first), EntryValue::from_bytes([first; HASH_SIZE]));

        let vectors = [
            (vec![], ROOT_EMPTY),
            (vec![entry(0x00)], ROOT_ONE),
            (
                vec![entry(0x00), entry(0x80), entry(0xa0), entry(0xc0)],
                ROOT_FOUR,
            ),
        ];
        for (entries, root) in vectors {
            assert_eq!(hex::encode(build(&entries).root().as_bytes()), root);
        }
    }
}
