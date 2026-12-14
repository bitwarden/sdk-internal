#![doc = include_str!("../README.md")]

mod client;
mod custom_types;
mod flight_recorder;
mod init;
mod platform;
mod pure_crypto;
mod ssh;
mod test_scheduler;

pub use bitwarden_autotype::wasm::*;
pub use bitwarden_crypto_identity::*;
pub use bitwarden_emergency_access::*;
pub use bitwarden_ipc::wasm::*;
pub use bitwarden_managed_settings::ManagedSettingsClient;
pub use bitwarden_member_administration::*;
pub use bitwarden_organization_account_recovery::*;
pub use bitwarden_organization_invite_link::*;
pub use bitwarden_server_communication_config::wasm::*;
pub use bitwarden_shared_unlock::wasm::*;
pub use bitwarden_web_connector::wasm::*;
pub use client::PasswordManagerClient;
pub use flight_recorder::{
    FlightRecorderClient, enable_flight_recorder_collection, enable_flight_recorder_forwarding,
};
pub use init::init_sdk;
#[cfg(feature = "debug-capabilities")]
pub use {bitwarden_pm::debug::DebugClient, bitwarden_state::debug::StateDebug};
