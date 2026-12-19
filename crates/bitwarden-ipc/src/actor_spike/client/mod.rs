//! The IPC client: the core without I/O, the driver that implements the crate's `IpcClient` on
//! top of it, and a per-peer task that drives one crypto provider on its own.

pub(crate) mod core;
pub(crate) mod driver;
pub(crate) mod peer_task;
