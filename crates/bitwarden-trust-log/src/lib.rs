#![doc = include_str!("../README.md")]

mod actor;
mod encoding;
mod error;
mod key;
mod key_set;
mod link;
mod log;
mod message;
mod registry;
pub mod sync;
mod verifier;

pub use actor::{ActorId, ActorKind};
pub use error::{AppendError, RegistryError, VerifyError, VerifyErrorReason};
pub use key::{KeyAlgorithm, KeyScope, KeyState, KeyType, RevocationReason};
pub use link::{EncodedLink, LinkHash, Pin};
pub use log::TrustLog;
pub use message::{AddKeyBody, Message, MessageType, RevokeKeyBody};
pub use registry::{Registry, Visibility};
pub use verifier::{Replay, Verifier};
