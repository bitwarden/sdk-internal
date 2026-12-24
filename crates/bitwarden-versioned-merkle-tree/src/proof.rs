use thiserror::Error;

use crate::{
    RootHash, ValueHash,
    hash::{EMPTY, HASH_LEN, Hash, key_hash, leaf_hash, node_hash},
    tile::{LEVELS, take},
};

const END_EMPTY: u8 = 0;
const END_KEY: u8 = 1;
const END_OTHER_KEY: u8 = 2;

/// Why a proof was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InvalidProofError {
    /// The bytes are not an encoded proof.
    #[error("The proof is malformed")]
    Malformed,

    /// The proof is for another key, value or root hash.
    #[error("The proof does not match the root hash")]
    RootMismatch,

    /// The proof ends at a leaf that does not belong at its position.
    #[error("The proof ends at a misplaced leaf")]
    MisplacedLeaf,
}

/// What the slot at the end of the path holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum End {
    Empty,
    Key(ValueHash),
    OtherKey { key: Hash, value: ValueHash },
}

/// Shows which value a key has in an epoch, or that it is absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// Siblings in each tile, from the root. Within a tile, they are ordered from its top.
    tiles: Vec<[Hash; LEVELS]>,
    end: End,
}

impl Proof {
    pub(crate) fn new(tiles: Vec<[Hash; LEVELS]>, end: End) -> Self {
        Self { tiles, end }
    }

    /// Returns the value hash of `key`, or `None` if the proof shows that it is absent.
    pub fn verify(
        &self,
        root: &RootHash,
        key: &[u8],
    ) -> Result<Option<ValueHash>, InvalidProofError> {
        let key = key_hash(key);
        let end = match &self.end {
            End::Empty => *EMPTY,
            End::Key(value) => leaf_hash(&key, value),
            End::OtherKey { key, value } => leaf_hash(key, value),
        };

        if self.root(&key, end) != *root.as_bytes() {
            return Err(InvalidProofError::RootMismatch);
        }

        match &self.end {
            End::Empty => Ok(None),
            End::Key(value) => Ok(Some(*value)),
            End::OtherKey { key: other, .. } => {
                let depth = self.tiles.len();
                if *other == key || other[..depth] != key[..depth] {
                    return Err(InvalidProofError::MisplacedLeaf);
                }

                Ok(None)
            }
        }
    }

    /// Hashes from the end of the path up to the root.
    fn root(&self, key: &Hash, end: Hash) -> Hash {
        let mut hash = end;

        for (siblings, slot) in self.tiles.iter().zip(key).rev() {
            for (level, sibling) in siblings.iter().enumerate().rev() {
                // The top level uses the most significant bit of the slot.
                let is_right = slot & (0x80 >> level) != 0;

                hash = match (is_right, hash == *EMPTY && *sibling == *EMPTY) {
                    (_, true) => *EMPTY,
                    (true, false) => node_hash(sibling, &hash),
                    (false, false) => node_hash(&hash, sibling),
                };
            }
        }

        hash
    }

    /// Encodes the proof.
    pub fn to_bytes(&self) -> Vec<u8> {
        // A path has at most 32 tiles.
        let mut bytes = vec![self.tiles.len() as u8];

        for siblings in &self.tiles {
            let present_at = bytes.len();
            bytes.push(0);

            for (level, sibling) in siblings.iter().enumerate() {
                if *sibling == *EMPTY {
                    continue;
                }

                bytes[present_at] |= 1 << level;
                bytes.extend_from_slice(sibling);
            }
        }

        match &self.end {
            End::Empty => bytes.push(END_EMPTY),
            End::Key(value) => {
                bytes.push(END_KEY);
                bytes.extend_from_slice(value.as_bytes());
            }
            End::OtherKey { key, value } => {
                bytes.push(END_OTHER_KEY);
                bytes.extend_from_slice(key);
                bytes.extend_from_slice(value.as_bytes());
            }
        }

        bytes
    }

    /// Decodes a proof. It is not verified yet.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidProofError> {
        Self::decode(bytes).ok_or(InvalidProofError::Malformed)
    }

    fn decode(mut bytes: &[u8]) -> Option<Self> {
        let [depth] = take(&mut bytes)?;
        if !(1..=HASH_LEN).contains(&usize::from(depth)) {
            return None;
        }

        let mut tiles = Vec::with_capacity(usize::from(depth));
        for _ in 0..depth {
            let [present] = take(&mut bytes)?;
            let mut siblings = [*EMPTY; LEVELS];

            for (level, sibling) in siblings.iter_mut().enumerate() {
                if present & (1 << level) == 0 {
                    continue;
                }

                *sibling = take(&mut bytes)?;
                // Must be left out, so that a proof has only one encoding.
                if *sibling == *EMPTY {
                    return None;
                }
            }

            tiles.push(siblings);
        }

        let end = match take(&mut bytes)? {
            [END_EMPTY] => End::Empty,
            [END_KEY] => End::Key(take::<HASH_LEN>(&mut bytes)?.into()),
            [END_OTHER_KEY] => End::OtherKey {
                key: take(&mut bytes)?,
                value: take::<HASH_LEN>(&mut bytes)?.into(),
            },
            _ => return None,
        };

        bytes.is_empty().then_some(Self { tiles, end })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"key";

    fn one_tile(end: End) -> Proof {
        Proof::new(vec![[*EMPTY; LEVELS]], end)
    }

    /// Root hash that makes the path of `proof` valid.
    fn root_of(proof: &Proof, end: Hash) -> RootHash {
        proof.root(&key_hash(KEY), end).into()
    }

    #[test]
    fn rejects_other_leaf_with_requested_key() {
        let key = key_hash(KEY);
        let value = [1; HASH_LEN].into();
        let proof = one_tile(End::OtherKey { key, value });
        let root = root_of(&proof, leaf_hash(&key, &value));

        assert_eq!(
            proof.verify(&root, KEY),
            Err(InvalidProofError::MisplacedLeaf)
        );
    }

    #[test]
    fn rejects_other_leaf_from_another_slot() {
        let mut key = key_hash(KEY);
        key[0] ^= 1;
        let value = [1; HASH_LEN].into();
        let proof = one_tile(End::OtherKey { key, value });
        let root = root_of(&proof, leaf_hash(&key, &value));

        assert_eq!(
            proof.verify(&root, KEY),
            Err(InvalidProofError::MisplacedLeaf)
        );
    }

    #[test]
    fn rejects_other_leaf_from_another_tile() {
        let mut key = key_hash(KEY);
        key[1] ^= 1;
        let value = [1; HASH_LEN].into();
        let proof = Proof::new(vec![[*EMPTY; LEVELS]; 2], End::OtherKey { key, value });
        let root = root_of(&proof, leaf_hash(&key, &value));

        assert_eq!(
            proof.verify(&root, KEY),
            Err(InvalidProofError::MisplacedLeaf)
        );
    }

    #[test]
    fn decode_rejects_malformed_bytes() {
        let mut siblings = [*EMPTY; LEVELS];
        siblings[3] = [9; HASH_LEN];
        let proof = Proof::new(vec![siblings], End::Key([1; HASH_LEN].into()));
        let bytes = proof.to_bytes();
        assert_eq!(Proof::from_bytes(&bytes), Ok(proof));

        for len in 0..bytes.len() {
            let result = Proof::from_bytes(&bytes[..len]);
            assert_eq!(
                result,
                Err(InvalidProofError::Malformed),
                "cut to {len} bytes"
            );
        }

        let trailing = [&bytes[..], &[0]].concat();
        let no_tiles = [0, END_EMPTY];
        let too_deep = [&[HASH_LEN as u8 + 1][..], &[0; HASH_LEN + 1], &[END_EMPTY]].concat();
        let unknown_end = [1, 0, END_OTHER_KEY + 1];
        let explicit_empty = [&[1, 1][..], &*EMPTY, &[END_EMPTY]].concat();

        for bytes in [
            &trailing[..],
            &no_tiles,
            &too_deep,
            &unknown_end,
            &explicit_empty,
        ] {
            assert_eq!(Proof::from_bytes(bytes), Err(InvalidProofError::Malformed));
        }
    }
}
