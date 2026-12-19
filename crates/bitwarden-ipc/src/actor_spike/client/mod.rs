//! The IPC client: the core without I/O, and the driver that implements the crate's `IpcClient`
//! on top of it.

pub(crate) mod core;
pub(crate) mod driver;
