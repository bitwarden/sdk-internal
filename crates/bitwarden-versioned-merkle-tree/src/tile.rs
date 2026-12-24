use std::collections::BTreeMap;

use crate::{
    Epoch, ValueHash,
    hash::{EMPTY, HASH_LEN, Hash, leaf_hash, node_hash, record_hash},
};

const SLOTS: usize = 256;
/// Levels of the binary tree over the slots.
pub(crate) const LEVELS: usize = 8;

const FORMAT_VERSION: u8 = 1;
const BITMAP_LEN: usize = SLOTS / 8;
const EPOCH_LEN: usize = size_of::<u64>();
const CHECKSUM_LEN: usize = 8;
/// Length of a tile with 256 leaves.
pub(crate) const MAX_RECORD_LEN: usize = 1 + 2 * BITMAP_LEN + SLOTS * 2 * HASH_LEN + CHECKSUM_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slot {
    Empty,
    Leaf { key: Hash, value: ValueHash },
    Inner { hash: Hash, epoch: Epoch },
}

impl Slot {
    fn hash(&self) -> Hash {
        match self {
            Slot::Empty => *EMPTY,
            Slot::Leaf { key, value } => leaf_hash(key, value),
            Slot::Inner { hash, .. } => *hash,
        }
    }
}

/// 256 slots of the tree, stored as one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tile {
    /// Slots that are not empty.
    slots: BTreeMap<u8, Slot>,
}

impl Tile {
    pub(crate) fn empty() -> Self {
        Self {
            slots: BTreeMap::new(),
        }
    }

    pub(crate) fn slot(&self, index: u8) -> Slot {
        self.slots.get(&index).copied().unwrap_or(Slot::Empty)
    }

    pub(crate) fn set(&mut self, index: u8, slot: Slot) {
        if slot == Slot::Empty {
            self.slots.remove(&index);
            return;
        }

        self.slots.insert(index, slot);
    }

    /// Returns whether the slots are possible in a tile that `tile_epoch` stored at `path`.
    ///
    /// The key of a leaf must lead to its slot. A child tile cannot be newer than its parent.
    pub(crate) fn fits(&self, tile_epoch: Epoch, path: &[u8]) -> bool {
        self.slots.iter().all(|(index, slot)| match slot {
            Slot::Leaf { key, .. } => key.starts_with(path) && key[path.len()] == *index,
            Slot::Inner { epoch, .. } => *epoch <= tile_epoch,
            Slot::Empty => true,
        })
    }

    pub(crate) fn hash(&self) -> Hash {
        let mut row = self.slot_hashes();
        while row.len() > 1 {
            row = parent_row(&row);
        }

        row[0]
    }

    /// Returns the siblings on the path to a slot, from the top of the tile.
    pub(crate) fn siblings(&self, index: u8) -> [Hash; LEVELS] {
        let mut siblings = [*EMPTY; LEVELS];
        let mut row = self.slot_hashes();
        let mut at = usize::from(index);

        for sibling in siblings.iter_mut().rev() {
            *sibling = row[at ^ 1];
            row = parent_row(&row);
            at /= 2;
        }

        siblings
    }

    fn slot_hashes(&self) -> Vec<Hash> {
        (0..=u8::MAX).map(|index| self.slot(index).hash()).collect()
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut used = [0; BITMAP_LEN];
        let mut inner = [0; BITMAP_LEN];
        let mut entries = Vec::new();

        for (index, slot) in &self.slots {
            let index = usize::from(*index);
            match slot {
                Slot::Empty => {}
                Slot::Leaf { key, value } => {
                    set_bit(&mut used, index);
                    entries.extend_from_slice(key);
                    entries.extend_from_slice(value.as_bytes());
                }
                Slot::Inner { hash, epoch } => {
                    set_bit(&mut used, index);
                    set_bit(&mut inner, index);
                    entries.extend_from_slice(hash);
                    entries.extend_from_slice(&epoch.number().to_be_bytes());
                }
            }
        }

        seal(&[&[FORMAT_VERSION], &used[..], &inner[..], &entries[..]].concat())
    }

    /// Returns `None` if the record is malformed.
    pub(crate) fn decode(record: &[u8]) -> Option<Self> {
        if record.len() > MAX_RECORD_LEN {
            return None;
        }

        let mut record = unseal(record)?;
        let [version] = take(&mut record)?;
        if version != FORMAT_VERSION {
            return None;
        }

        let used: [u8; BITMAP_LEN] = take(&mut record)?;
        let inner: [u8; BITMAP_LEN] = take(&mut record)?;
        let mut tile = Self::empty();

        for index in 0..=u8::MAX {
            let at = usize::from(index);
            let slot = match (has_bit(&used, at), has_bit(&inner, at)) {
                (false, false) => Slot::Empty,
                (false, true) => return None,
                (true, false) => Slot::Leaf {
                    key: take::<HASH_LEN>(&mut record)?,
                    value: take::<HASH_LEN>(&mut record)?.into(),
                },
                (true, true) => Slot::Inner {
                    hash: take::<HASH_LEN>(&mut record)?,
                    epoch: Epoch::new(u64::from_be_bytes(take::<EPOCH_LEN>(&mut record)?)),
                },
            };

            // An inner slot has keys below it.
            if matches!(slot, Slot::Inner { hash, .. } if hash == *EMPTY) {
                return None;
            }

            tile.set(index, slot);
        }

        record.is_empty().then_some(tile)
    }
}

/// Hashes each pair of neighbours. Two empty subtrees form an empty one.
fn parent_row(row: &[Hash]) -> Vec<Hash> {
    row.chunks_exact(2)
        .map(|pair| {
            if pair[0] == *EMPTY && pair[1] == *EMPTY {
                return *EMPTY;
            }

            node_hash(&pair[0], &pair[1])
        })
        .collect()
}

/// Appends the checksum.
fn seal(body: &[u8]) -> Vec<u8> {
    [body, &record_hash(body)[..CHECKSUM_LEN]].concat()
}

/// Removes the checksum, or returns `None` if it is wrong.
fn unseal(record: &[u8]) -> Option<&[u8]> {
    let (body, checksum) = record.split_last_chunk::<CHECKSUM_LEN>()?;

    record_hash(body).starts_with(checksum).then_some(body)
}

fn set_bit(bitmap: &mut [u8; BITMAP_LEN], index: usize) {
    bitmap[index / 8] |= 1 << (index % 8);
}

fn has_bit(bitmap: &[u8; BITMAP_LEN], index: usize) -> bool {
    bitmap[index / 8] & (1 << (index % 8)) != 0
}

/// Removes the first `N` bytes from `input`, or returns `None` if it is shorter.
pub(crate) fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = input.split_first_chunk()?;
    *input = tail;
    Some(*head)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Tile {
        let mut tile = Tile::empty();
        tile.set(
            0,
            Slot::Leaf {
                key: [1; HASH_LEN],
                value: [2; HASH_LEN].into(),
            },
        );
        tile.set(
            255,
            Slot::Inner {
                hash: [3; HASH_LEN],
                epoch: Epoch::new(7),
            },
        );
        tile
    }

    #[test]
    fn encoding_round_trips() {
        for tile in [Tile::empty(), sample()] {
            assert_eq!(Tile::decode(&tile.encode()), Some(tile));
        }
    }

    #[test]
    fn decode_rejects_malformed_records() {
        let record = sample().encode();
        let body = unseal(&record).unwrap();

        for len in 0..body.len() {
            assert_eq!(Tile::decode(&seal(&body[..len])), None, "cut to {len}");
        }

        assert_eq!(Tile::decode(&seal(&[body, &[0]].concat())), None);

        let mut wrong_version = body.to_vec();
        wrong_version[0] = FORMAT_VERSION + 1;
        assert_eq!(Tile::decode(&seal(&wrong_version)), None);

        let mut unused_inner = body.to_vec();
        unused_inner[1 + BITMAP_LEN] |= 0b10;
        assert_eq!(Tile::decode(&seal(&unused_inner)), None);
    }

    /// The tile would have the same hash without the slot.
    #[test]
    fn decode_rejects_empty_inner_slot() {
        let mut tile = sample();
        tile.set(
            1,
            Slot::Inner {
                hash: *EMPTY,
                epoch: Epoch::FIRST,
            },
        );

        assert_eq!(tile.hash(), sample().hash());
        assert_eq!(Tile::decode(&tile.encode()), None);
    }

    #[test]
    fn decode_rejects_wrong_checksum() {
        let record = sample().encode();

        for bit in 0..record.len() * 8 {
            let mut changed = record.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(Tile::decode(&changed), None, "bit {bit}");
        }

        assert_eq!(Tile::decode(&[]), None);
    }

    #[test]
    fn largest_record() {
        let mut tile = Tile::empty();
        for index in 0..=u8::MAX {
            tile.set(
                index,
                Slot::Leaf {
                    key: [index; HASH_LEN],
                    value: [0; HASH_LEN].into(),
                },
            );
        }

        assert_eq!(tile.encode().len(), MAX_RECORD_LEN);
    }

    #[test]
    fn leaf_fits_only_on_its_path() {
        let mut tile = Tile::empty();
        let mut key = [0; HASH_LEN];
        key[..3].copy_from_slice(&[1, 2, 3]);
        let value = [0; HASH_LEN].into();
        tile.set(3, Slot::Leaf { key, value });

        assert!(tile.fits(Epoch::FIRST, &[1, 2]));
        assert!(!tile.fits(Epoch::FIRST, &[1, 1]));
        assert!(!tile.fits(Epoch::FIRST, &[1]));
    }

    #[test]
    fn inner_slot_fits_only_from_its_epoch() {
        let mut tile = Tile::empty();
        let hash = [3; HASH_LEN];
        let epoch = Epoch::new(7);
        tile.set(0, Slot::Inner { hash, epoch });

        assert!(tile.fits(Epoch::new(7), &[]));
        assert!(!tile.fits(Epoch::new(6), &[]));
    }

    #[test]
    fn tile_without_keys_has_empty_hash() {
        assert_eq!(Tile::empty().hash(), *EMPTY);
    }
}
