use std::collections::BTreeMap;

use crate::{
    CommitError, Epoch, EpochHeader, LookupError, Position, PrepareError, Proof, RootHash, Storage,
    ValueHash, WriteError,
    error::ReadError,
    hash::{HASH_LEN, Hash, key_hash},
    proof::End,
    tile::{Slot, Tile},
    update::{Entry, Update, by_slot},
};

/// Merkle tree that keeps every epoch.
#[derive(Debug)]
pub struct VersionedMerkleTree<S> {
    storage: S,
}

/// The next epoch, before it is stored.
#[derive(Debug)]
#[must_use = "the epoch is only stored by `VersionedMerkleTree::commit`"]
pub struct PendingEpoch {
    header: EpochHeader,
    /// Root tile that the epoch was prepared from, or `None` for the first epoch.
    previous_root: Option<Tile>,
    records: Vec<(Position, Vec<u8>)>,
}

impl PendingEpoch {
    /// Returns the number that the epoch gets.
    pub fn epoch(&self) -> Epoch {
        self.header.epoch
    }

    /// Returns the root hash that the epoch gets.
    pub fn root_hash(&self) -> RootHash {
        self.header.root_hash
    }

    /// Returns the header that the epoch gets. Its hash identifies the epoch.
    pub fn header(&self) -> EpochHeader {
        self.header
    }
}

impl<S: Storage> VersionedMerkleTree<S> {
    /// Opens the tree in `storage`. An empty storage is a tree without epochs.
    pub fn new(storage: S) -> Self {
        Self { storage }
    }

    /// Returns the newest epoch, or `None` if there is none.
    pub async fn latest_epoch(&self) -> Result<Option<Epoch>, S::Error> {
        self.storage.latest_epoch().await
    }

    /// Returns the root hash of an epoch.
    pub async fn root_hash(&self, epoch: Epoch) -> Result<RootHash, LookupError<S::Error>> {
        Ok(self.root_tile(epoch).await?.hash().into())
    }

    /// Returns the header of an epoch. Its hash identifies the epoch.
    pub async fn header(&self, epoch: Epoch) -> Result<EpochHeader, LookupError<S::Error>> {
        let root_hash = self.root_hash(epoch).await?;
        let previous_root_hash = match epoch.previous() {
            Some(previous) => self.root_hash(previous).await?,
            None => EpochHeader::NO_PREVIOUS,
        };

        Ok(EpochHeader {
            epoch,
            root_hash,
            previous_root_hash,
        })
    }

    /// Returns the value hash of `key` at `epoch`, or `None` if the key was absent.
    pub async fn lookup(
        &self,
        key: &[u8],
        epoch: Epoch,
    ) -> Result<Option<ValueHash>, LookupError<S::Error>> {
        let key = key_hash(key);
        let path = self.path(&key, epoch).await?;

        Ok(match path_end(&path, &key) {
            End::Key(value) => Some(value),
            End::Empty | End::OtherKey { .. } => None,
        })
    }

    /// Returns a proof of the value of `key` at `epoch`, or of its absence.
    pub async fn prove(&self, key: &[u8], epoch: Epoch) -> Result<Proof, LookupError<S::Error>> {
        let key = key_hash(key);
        let path = self.path(&key, epoch).await?;

        let end = path_end(&path, &key);
        let siblings = path
            .iter()
            .zip(key)
            .map(|(tile, slot)| tile.siblings(slot))
            .collect();

        Ok(Proof::new(siblings, end))
    }

    /// Computes the next epoch, in which the given keys have new values. Stores nothing.
    ///
    /// `previous` is the header of the newest epoch, as the caller remembers it, or `None` for the
    /// first epoch. A header read from this tree does not detect a damaged storage.
    ///
    /// Save [`PendingEpoch::header`] before [`Self::commit`], and keep `previous` until the commit
    /// succeeds. After a crash in between, the newest epoch has one of these two headers.
    ///
    /// Without updates, the epoch has the same root hash as the one before.
    pub async fn prepare(
        &self,
        previous: Option<EpochHeader>,
        updates: &[(&[u8], ValueHash)],
    ) -> Result<PendingEpoch, PrepareError<S::Error>> {
        let entries = sorted_entries(updates)?;
        let latest = self
            .storage
            .latest_epoch()
            .await
            .map_err(PrepareError::Storage)?;

        if latest != previous.map(|previous| previous.epoch) {
            return Err(PrepareError::UnexpectedEpoch { latest });
        }

        let (epoch, previous_root_hash, previous_root) = match previous {
            Some(previous) => {
                let root = self.expected_root(&previous).await?;
                let epoch = previous.epoch.next().ok_or(PrepareError::EpochsExhausted)?;
                (epoch, previous.root_hash, Some(root))
            }
            None => (Epoch::FIRST, EpochHeader::NO_PREVIOUS, None),
        };

        let old = match &previous_root {
            Some(root) => self.touched_tiles(root.clone(), &entries).await?,
            None => BTreeMap::new(),
        };

        let (root_hash, records) = Update::new(epoch, old).run(&entries);

        Ok(PendingEpoch {
            header: EpochHeader {
                epoch,
                root_hash: root_hash.into(),
                previous_root_hash,
            },
            previous_root,
            records,
        })
    }

    /// Stores a prepared epoch.
    ///
    /// Fails with [`CommitError::Conflict`] if another epoch was committed since it was prepared,
    /// and with [`CommitError::UnexpectedRoot`] or [`CommitError::Corrupt`] if the previous epoch
    /// is missing, damaged, or has another root tile. Tiles below the root are not compared, so
    /// commit an epoch only to the tree that prepared it.
    ///
    /// After [`CommitError::Storage`], the epoch can be stored or not, for example if only the
    /// response was lost. Compare [`Self::root_hash`] of the epoch before preparing it again.
    pub async fn commit(&self, pending: PendingEpoch) -> Result<Epoch, CommitError<S::Error>> {
        let PendingEpoch {
            header,
            previous_root,
            records,
        } = pending;
        let epoch = header.epoch;

        if let Some(previous) = epoch.previous() {
            // Trees with the same root hash can store their tiles in different epochs.
            let root = self.read_tile(previous, &Position::root()).await?;
            if root.is_none() || root != previous_root {
                return Err(CommitError::UnexpectedRoot { epoch });
            }
        }

        match self.storage.write_epoch(epoch, records).await {
            Ok(()) => Ok(epoch),
            Err(WriteError::EpochExists) => Err(CommitError::Conflict { epoch }),
            Err(WriteError::Storage(error)) => Err(CommitError::Storage(error)),
        }
    }

    /// Reads the root tile of the newest epoch, which must have the root hash of `header`.
    async fn expected_root(&self, header: &EpochHeader) -> Result<Tile, PrepareError<S::Error>> {
        let position = Position::root();
        let root = self
            .read_tile(header.epoch, &position)
            .await?
            .ok_or_else(|| corrupt(header.epoch, &position))?;

        if root.hash() != *header.root_hash.as_bytes() {
            return Err(PrepareError::UnexpectedEpoch {
                latest: Some(header.epoch),
            });
        }

        Ok(root)
    }

    /// Reads the tiles on the path to `key`, from the root to the slot that ends it.
    async fn path(&self, key: &Hash, epoch: Epoch) -> Result<Vec<Tile>, LookupError<S::Error>> {
        let mut position = Position::root();
        let mut tile = self.root_tile(epoch).await?;
        let mut path = Vec::new();

        for &index in key {
            let slot = tile.slot(index);
            path.push(tile);

            let Slot::Inner { hash, epoch } = slot else {
                return Ok(path);
            };

            position = position.child(index);
            tile = self.child_tile(epoch, &position, &hash).await?;
        }

        // `child_tile` rejects positions below the last level.
        Ok(path)
    }

    /// Reads all tiles below `root_tile` that the entries can change.
    async fn touched_tiles(
        &self,
        root_tile: Tile,
        entries: &[Entry],
    ) -> Result<BTreeMap<Position, Tile>, ReadError<S::Error>> {
        let mut tiles = BTreeMap::new();
        let mut todo = vec![(Position::root(), root_tile, entries)];

        while let Some((position, tile, entries)) = todo.pop() {
            for (index, group) in by_slot(entries, position.depth()) {
                let Slot::Inner { hash, epoch } = tile.slot(index) else {
                    continue;
                };

                let child = position.child(index);
                let child_tile = self.child_tile(epoch, &child, &hash).await?;
                todo.push((child, child_tile, group));
            }

            tiles.insert(position, tile);
        }

        Ok(tiles)
    }

    async fn root_tile(&self, epoch: Epoch) -> Result<Tile, LookupError<S::Error>> {
        let root = Position::root();
        if let Some(tile) = self.read_tile(epoch, &root).await? {
            return Ok(tile);
        }

        let latest = self
            .storage
            .latest_epoch()
            .await
            .map_err(LookupError::Storage)?;

        if latest.is_none_or(|latest| epoch > latest) {
            return Err(LookupError::EpochNotFound {
                requested: epoch,
                latest,
            });
        }

        // Every committed epoch has a root tile. The epoch can be newer than the first read.
        match self.read_tile(epoch, &root).await? {
            Some(tile) => Ok(tile),
            None => Err(corrupt(epoch, &root).into()),
        }
    }

    /// Reads a tile and checks it against the hash in its parent.
    async fn child_tile(
        &self,
        epoch: Epoch,
        position: &Position,
        hash: &Hash,
    ) -> Result<Tile, ReadError<S::Error>> {
        if position.depth() >= HASH_LEN {
            return Err(corrupt(epoch, position));
        }

        match self.read_tile(epoch, position).await? {
            Some(tile) if tile.hash() == *hash => Ok(tile),
            _ => Err(corrupt(epoch, position)),
        }
    }

    async fn read_tile(
        &self,
        epoch: Epoch,
        position: &Position,
    ) -> Result<Option<Tile>, ReadError<S::Error>> {
        let record = self
            .storage
            .read(epoch, position)
            .await
            .map_err(ReadError::Storage)?;

        let Some(record) = record else {
            return Ok(None);
        };

        match Tile::decode(&record) {
            Some(tile) if tile.fits(epoch, position.as_bytes()) => Ok(Some(tile)),
            _ => Err(corrupt(epoch, position)),
        }
    }
}

fn corrupt<E>(epoch: Epoch, position: &Position) -> ReadError<E> {
    ReadError::Corrupt {
        epoch,
        position: position.clone(),
    }
}

/// Returns what the last tile of a path holds for `key`.
fn path_end(path: &[Tile], key: &Hash) -> End {
    let last = path
        .iter()
        .zip(key)
        .next_back()
        .map(|(tile, index)| tile.slot(*index));

    match last {
        Some(Slot::Leaf { key: leaf, value }) if leaf == *key => End::Key(value),
        Some(Slot::Leaf { key, value }) => End::OtherKey { key, value },
        // `path` never ends at an inner slot.
        Some(Slot::Empty | Slot::Inner { .. }) | None => End::Empty,
    }
}

/// Hashes the keys and sorts the updates by them.
fn sorted_entries<E>(updates: &[(&[u8], ValueHash)]) -> Result<Vec<Entry>, PrepareError<E>> {
    let mut entries = BTreeMap::new();

    for (index, (key, value)) in updates.iter().enumerate() {
        if entries.insert(key_hash(key), *value).is_some() {
            return Err(PrepareError::DuplicateKey { index });
        }
    }

    Ok(entries
        .into_iter()
        .map(|(key, value)| Entry { key, value })
        .collect())
}
