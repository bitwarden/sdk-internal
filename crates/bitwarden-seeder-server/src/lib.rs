#![doc = include_str!("../README.md")]

uniffi::setup_scaffolding!();

mod seeder_client;

pub use seeder_client::SeederClient;
