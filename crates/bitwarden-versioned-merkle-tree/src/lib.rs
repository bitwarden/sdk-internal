#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

// Each module only uses the ones below it. All of them can use `hash` and `position`.
//
//   tree                      reads the storage, and prepares and commits epochs
//     ├──► update ──► tile    applies new values to tiles
//     ├──► proof ───► tile    verification, without storage
//     ├──► header             epoch hash
//     └──► storage            trait, implemented by `memory`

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
