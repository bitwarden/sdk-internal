use thiserror::Error;

use super::{
    EntryKey, EntryValue, Lookup, RootHash, SignedEpoch,
    tree::{Tree, TreeInsertError},
};
use crate::protocol::{
    Suite,
    encoding::{decode_tree, encode_tree},
};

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
pub struct PrunedTree<S: Suite>(Tree<S>);

impl<S: Suite> PrunedTree<S> {
    pub(crate) fn new(tree: &Tree<S>, keys: &[EntryKey]) -> Self {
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

    /// Encodes the tree.
    pub fn to_bytes(&self) -> Vec<u8> {
        encode_tree(&self.0)
    }

    /// Decodes a tree. Fails if a node is not where its key belongs.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MalformedProofError> {
        decode_tree(bytes).map(Self).ok_or(MalformedProofError)
    }
}

/// What a server shows a client: the latest signed epoch, and the part of its tree that holds the
/// keys the client asked for.
#[derive(Clone, Debug)]
pub struct EpochProof<S: Suite> {
    /// The epoch.
    pub epoch: SignedEpoch<S>,
    /// A part of the tree of the epoch.
    pub tree: PrunedTree<S>,
}

impl<S: Suite> PartialEq for EpochProof<S> {
    fn eq(&self, other: &Self) -> bool {
        self.epoch == other.epoch && self.tree.to_bytes() == other.tree.to_bytes()
    }
}
