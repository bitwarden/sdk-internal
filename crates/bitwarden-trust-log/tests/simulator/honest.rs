//! Random histories served by an honest server.

use bitwarden_crypto::KeyStore;
use bitwarden_trust_log::MessageType;

use crate::{
    server::Request,
    world::{APPLICATION_TYPES, ENTITLEMENTS, World},
};

const SEEDS: u64 = 24;
const HISTORY_LENGTH: usize = 30;

/// Returns the full request, and a sparse request for every subset of the application types.
pub fn all_requests() -> Vec<Request> {
    let subsets = 0..1usize << APPLICATION_TYPES.len();
    let sparse = subsets.map(|subset| {
        let types: Vec<MessageType> = APPLICATION_TYPES
            .into_iter()
            .enumerate()
            .filter(|(index, _)| subset & (1 << index) != 0)
            .map(|(_, message_type)| message_type)
            .collect();
        Request::Sparse(types.into_iter().collect())
    });

    std::iter::once(Request::Full).chain(sparse).collect()
}

#[test]
fn readers_match_the_model() {
    for seed in 0..SEEDS {
        let store = KeyStore::default();
        let world = World::with_history(&store, seed, HISTORY_LENGTH);

        for request in all_requests() {
            for entitlement in ENTITLEMENTS {
                let log = world.verify(&request, entitlement, None).unwrap();
                world.model.assert_matches(&log, &request, entitlement);
            }
        }
    }
}

#[test]
fn prefixes_are_valid_pins() {
    let store = KeyStore::default();
    let world = World::with_history(&store, 0, HISTORY_LENGTH);
    let request = Request::Full;
    let entitlement = ENTITLEMENTS[2];

    for length in 1..=world.server.links.len() {
        let prefix = world
            .verify_links(&world.server.links[..length], &request, entitlement, None)
            .unwrap();

        let full = world
            .verify(&request, entitlement, Some(prefix.head()))
            .unwrap();
        assert_eq!(full.head().sequence as usize, world.server.links.len() - 1);
    }
}
