//! Synchronizes trust logs between a server and local storage.
//!
//! [`Session`] decides what to do and [`SyncEngine`] does it:
//!
//! ```text
//!             Command                      SyncRemote
//!  Session ------------> SyncEngine -----> StorageRepository
//!          <------------            <----- KeyStore
//!              Event
//! ```

mod engine;
mod error;
mod session;
mod traits;
mod types;

pub use engine::SyncEngine;
pub use error::{RemoteError, SessionError, StorageError, SyncError};
pub use session::{Command, Event, Session};
pub use traits::{StorageRepository, SyncRemote};
pub use types::{
    Draft, FetchRequest, Outbox, Reader, ServedLog, StoredLog, Submission, SubmitOutcome, Synced,
};
