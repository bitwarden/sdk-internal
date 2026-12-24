use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use bitwarden_versioned_merkle_tree::{Epoch, Position, Storage, WriteError};

/// Allocation unit of common file systems. A file uses at least one block.
const BLOCK_LEN: u64 = 4096;
const UNFINISHED_PREFIX: &str = ".unfinished-";

/// Total traffic between the tree and the storage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    pub reads: u64,
    pub read_bytes: u64,
    pub writes: u64,
    pub written_bytes: u64,
    /// [`Self::written_bytes`], with each file rounded up to whole blocks.
    pub written_blocks_bytes: u64,
}

impl Traffic {
    pub fn add_read(&mut self, record: &[u8]) {
        self.reads += 1;
        self.read_bytes += record.len() as u64;
    }

    pub fn add_writes(&mut self, records: &[(Position, Vec<u8>)]) {
        for (_, record) in records {
            let len = record.len() as u64;
            self.writes += 1;
            self.written_bytes += len;
            self.written_blocks_bytes += len.next_multiple_of(BLOCK_LEN);
        }
    }

    pub fn since(self, earlier: Self) -> Self {
        Self {
            reads: self.reads - earlier.reads,
            read_bytes: self.read_bytes - earlier.read_bytes,
            writes: self.writes - earlier.writes,
            written_bytes: self.written_bytes - earlier.written_bytes,
            written_blocks_bytes: self.written_blocks_bytes - earlier.written_blocks_bytes,
        }
    }
}

/// Stores each record as the file `[directory]/[epoch]/[position]`.
///
/// ```text
/// 0/root  0/a1  0/a107
/// 1/root  1/a1
/// ```
///
/// Files are not synced to the disk. Clones count into the same [`Traffic`].
#[derive(Clone)]
pub struct DirStorage {
    directory: PathBuf,
    traffic: Arc<Mutex<Traffic>>,
}

impl DirStorage {
    pub fn open(directory: &Path) -> Self {
        Self {
            directory: directory.to_owned(),
            traffic: Arc::default(),
        }
    }

    pub fn traffic(&self) -> Traffic {
        *self.traffic.lock().unwrap()
    }

    /// Returns the names of the records of an epoch.
    pub fn records(&self, epoch: Epoch) -> BTreeSet<String> {
        fs::read_dir(self.epoch_path(epoch))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    fn epoch_path(&self, epoch: Epoch) -> PathBuf {
        self.directory.join(epoch.to_string())
    }

    /// Creates a directory that no other writer uses.
    fn unfinished_path(&self) -> io::Result<PathBuf> {
        for number in 0_u64.. {
            let path = self.directory.join(format!("{UNFINISHED_PREFIX}{number}"));

            match fs::create_dir(&path) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                result => return result.map(|()| path),
            }
        }

        unreachable!("a number is free")
    }

    /// Fills a directory under a temporary name, and then renames it to the epoch.
    fn write(
        &self,
        epoch: Epoch,
        records: &[(Position, Vec<u8>)],
    ) -> Result<(), WriteError<io::Error>> {
        let unfinished = self.unfinished_path().map_err(WriteError::Storage)?;
        for (position, record) in records {
            fs::write(unfinished.join(position.to_string()), record)
                .map_err(WriteError::Storage)?;
        }

        // Fails if the epoch exists, because its directory is not empty.
        let path = self.epoch_path(epoch);
        let Err(error) = fs::rename(&unfinished, &path) else {
            return Ok(());
        };

        fs::remove_dir_all(&unfinished).map_err(WriteError::Storage)?;
        if path.exists() {
            return Err(WriteError::EpochExists);
        }

        Err(WriteError::Storage(error))
    }
}

impl Storage for DirStorage {
    type Error = io::Error;

    async fn latest_epoch(&self) -> io::Result<Option<Epoch>> {
        let mut latest = None;

        for entry in fs::read_dir(&self.directory)? {
            // Skips unfinished epochs.
            let Some(number) = entry?
                .file_name()
                .to_str()
                .and_then(|name| name.parse().ok())
            else {
                continue;
            };

            latest = latest.max(Some(Epoch::new(number)));
        }

        Ok(latest)
    }

    async fn read(&self, epoch: Epoch, position: &Position) -> io::Result<Option<Vec<u8>>> {
        let path = self.epoch_path(epoch).join(position.to_string());
        let record = match fs::read(path) {
            Ok(record) => record,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };

        self.traffic.lock().unwrap().add_read(&record);
        Ok(Some(record))
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<io::Error>> {
        self.write(epoch, &records)?;

        self.traffic.lock().unwrap().add_writes(&records);
        Ok(())
    }
}
