#![doc = include_str!("../README.md")]

// Layers, each of which only uses the ones below it:
//
//   tree ──► storage            (reads and writes encoded tiles)
//     ├────► tile ──► hash      (slots, encoding, hash of a tile)
//     ├────► header ──► hash    (epoch hash)
//     └────► proof ──► hash     (verification, without storage)

mod error;
mod hash;
mod header;
mod memory;
mod position;
mod proof;
mod storage;
mod tile;
mod tree;
mod update;

#[cfg(any(test, feature = "conformance"))]
pub mod conformance;

pub use error::{CommitError, LookupError, PrepareError};
pub use hash::{RootHash, ValueHash};
pub use header::{EpochHash, EpochHeader};
pub use memory::MemoryStorage;
pub use position::{Epoch, Position};
pub use proof::{InvalidProofError, Proof};
pub use storage::{Storage, WriteError};
pub use tree::{PendingEpoch, VersionedMerkleTree};
