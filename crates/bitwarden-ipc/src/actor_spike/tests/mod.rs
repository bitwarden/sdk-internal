//! `properties.rs` holds the rules: one plain function per rule, and nothing else.
//! Every other file directly in this folder holds only tests, which check the rules or behavior.
//! `harness/` holds only the infrastructure that the tests run on, and no tests.

mod crypto_providers;
mod existing_client_tests;
mod harness;
mod model_checks;
mod peer_task;
mod properties;
mod real_keys;
mod replay;
mod scenarios;
