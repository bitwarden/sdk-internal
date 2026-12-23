//! Runs real devices against an emulated server over HTTP.
//!
//! ```text
//!  Device: SyncEngine            Emulator
//!    SdkStorage -> Disk            /trust-logs/… -> View -> CentralLog -> 4 auditors
//!    HttpRemote ------- HTTP ----^
//! ```

#![allow(clippy::unwrap_used)]

mod attacks;
mod central;
mod central_log;
mod device;
mod emulator;
mod failures;
mod honest;
mod keys;
mod messages;
mod requests;
