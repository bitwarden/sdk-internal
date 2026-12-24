use std::collections::BTreeMap;

use crate::{
    Epoch, Position, ValueHash,
    hash::Hash,
    tile::{Slot, Tile},
};

/// New value of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) key: Hash,
    pub(crate) value: ValueHash,
}

/// Splits entries, sorted by key, into groups that share a slot at `depth`.
pub(crate) fn by_slot(entries: &[Entry], depth: usize) -> impl Iterator<Item = (u8, &[Entry])> {
    entries
        .chunk_by(move |a, b| a.key[depth] == b.key[depth])
        .map(move |group| (group[0].key[depth], group))
}

/// Applies the entries of one epoch to the tiles they touch.
pub(crate) struct Update {
    epoch: Epoch,
    /// Existing tiles on the paths to the entries.
    old: BTreeMap<Position, Tile>,
    /// Encoded, because a tile in memory takes much more space than its record.
    changed: Vec<(Position, Vec<u8>)>,
}

impl Update {
    pub(crate) fn new(epoch: Epoch, old: BTreeMap<Position, Tile>) -> Self {
        Self {
            epoch,
            old,
            changed: Vec::new(),
        }
    }

    /// Returns the new root hash, and the records of the root tile and all tiles that changed.
    ///
    /// `entries` must be sorted by key, without duplicates.
    pub(crate) fn run(mut self, entries: &[Entry]) -> (Hash, Vec<(Position, Vec<u8>)>) {
        let root = Position::root();
        let old_root = self.old.get(&root).cloned().unwrap_or_else(Tile::empty);

        if let Some(hash) = self.apply(root.clone(), entries) {
            return (hash, self.changed);
        }

        // Every epoch has a root tile, also if nothing changed.
        (old_root.hash(), vec![(root, old_root.encode())])
    }

    /// Returns the new hash of the tile, or `None` if it did not change.
    fn apply(&mut self, position: Position, entries: &[Entry]) -> Option<Hash> {
        let old = self.old.remove(&position).unwrap_or_else(Tile::empty);
        let mut tile = old.clone();

        for (index, group) in by_slot(entries, position.depth()) {
            let slot = self.apply_slot(old.slot(index), position.child(index), group);
            tile.set(index, slot);
        }

        if tile == old {
            return None;
        }

        let hash = tile.hash();
        self.changed.push((position, tile.encode()));
        Some(hash)
    }

    fn apply_slot(&mut self, old: &Slot, child: Position, group: &[Entry]) -> Slot {
        let mut entries = group.to_vec();

        // A leaf that shares the slot with a new key moves down with it.
        if let Slot::Leaf { key, value } = *old
            && let Err(at) = entries.binary_search_by(|entry| entry.key.cmp(&key))
        {
            entries.insert(at, Entry { key, value });
        }

        if let (Slot::Empty | Slot::Leaf { .. }, [Entry { key, value }]) = (old, &entries[..]) {
            return Slot::Leaf {
                key: *key,
                value: *value,
            };
        }

        match self.apply(child, &entries) {
            Some(hash) => Slot::Inner {
                hash,
                epoch: self.epoch,
            },
            None => *old,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::HASH_LEN;

    fn entry(key: Hash, value: u8) -> Entry {
        Entry {
            key,
            value: [value; HASH_LEN].into(),
        }
    }

    /// Keys that differ only in the last bit need all 32 levels.
    #[test]
    fn splits_down_to_the_last_byte() {
        let mut other = [0; HASH_LEN];
        other[HASH_LEN - 1] = 1;
        let entries = [entry([0; HASH_LEN], 1), entry(other, 2)];

        let (_, changed) = Update::new(Epoch::FIRST, BTreeMap::new()).run(&entries);

        assert_eq!(changed.len(), HASH_LEN);
        let (position, record) = &changed[0];
        let tile = Tile::decode(record).unwrap();
        assert_eq!(position.depth(), HASH_LEN - 1);
        assert!(matches!(tile.slot(0), Slot::Leaf { .. }));
        assert!(matches!(tile.slot(1), Slot::Leaf { .. }));
    }

    #[test]
    fn existing_leaf_moves_down() {
        let mut other = [0; HASH_LEN];
        other[1] = 1;
        let first = entry([0; HASH_LEN], 1);
        let second = entry(other, 2);

        let (_, before) = Update::new(Epoch::FIRST, BTreeMap::new()).run(&[first]);
        let old = before
            .into_iter()
            .map(|(position, record)| (position, Tile::decode(&record).unwrap()))
            .collect();
        let split = Update::new(Epoch::new(1), old).run(&[second]);
        let at_once = Update::new(Epoch::new(1), BTreeMap::new()).run(&[first, second]);

        assert_eq!(split, at_once);
    }
}
