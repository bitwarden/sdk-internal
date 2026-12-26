#![doc = include_str!("../README.md")]

uniffi::setup_scaffolding!();

mod organization_invite;
mod seeder_client;

pub use organization_invite::{
    OrganizationInviteClient, OrganizationInviteError, OrganizationInviteResponse,
};
pub use seeder_client::SeederClient;
