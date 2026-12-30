//! Reads the vectors in `test-vectors/trust-log`. The README there describes the files.
//!
//! `cargo test -p bitwarden-trust-log --test json_vectors write_files -- --ignored` writes them
//! again.

#![allow(clippy::unwrap_used)]

mod client;
mod epochs;
mod generate;
mod links;
mod model;
#[allow(dead_code)]
#[path = "../common/suite.rs"]
mod suite;
mod tree;

use std::collections::BTreeSet;

use model::{ContradictionName, QuorumErrorName, UnprovenName, VerifyReasonName};

fn assert_covered(expected: &[&'static str], found: impl IntoIterator<Item = &'static str>) {
    let expected: BTreeSet<_> = expected.iter().copied().collect();
    let found: BTreeSet<_> = found.into_iter().collect();
    assert_eq!(found, expected);
}

#[test]
fn every_reason_has_a_case() {
    let links = links::vectors();
    let reasons = links.cases.invalid.iter().map(|case| case.expected.reason);
    assert_covered(
        VerifyReasonName::NAMES,
        reasons.map(|reason| reason.variant()),
    );

    let epochs = epochs::vectors();
    let errors = epochs.cases.quorums.iter().filter_map(|case| {
        let epochs::QuorumOutput::Error(error) = case.expected else {
            return None;
        };
        Some(error.variant())
    });
    assert_covered(QuorumErrorName::NAMES, errors);

    let client = client::vectors();
    let results = || client.cases.pulls.iter().map(|case| case.expected.result);
    let unproven = results().filter_map(|result| match result {
        client::PullResult::Unproven(reason) => Some(reason.variant()),
        _ => None,
    });
    assert_covered(UnprovenName::NAMES, unproven);
    let refused = results().filter_map(|result| match result {
        client::PullResult::Refused(error) => Some(error.variant()),
        _ => None,
    });
    assert_covered(ContradictionName::NAMES, refused);
}
