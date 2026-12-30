//! Checks which modules of the crate use which dependencies.

#![allow(clippy::unwrap_used)]

use std::{fs, path::Path};

const PROTOCOL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/protocol");
const CRYPTO: &str = "bitwarden_crypto";
/// The suite of Bitwarden, which only unit tests may use.
const SUITE: &str = "Bitwarden";
const UNIT_TESTS: &str = "#[cfg(test)]\nmod tests {";
/// CBOR, and the prefix of the hash domains.
const FORMAT: [&str; 3] = ["ciborium", "serde_bytes", "b\"bitwarden-"];

/// Returns the path and content of every source file below `directory`.
fn sources(directory: &Path) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(sources(&path));
            continue;
        }

        let content = fs::read_to_string(&path).unwrap();
        found.push((path.display().to_string(), content));
    }
    found
}

#[test]
fn protocol_has_no_cryptography() {
    let sources = sources(Path::new(PROTOCOL));
    assert!(!sources.is_empty());

    for (path, content) in sources {
        assert!(!content.contains(CRYPTO), "{path} uses {CRYPTO}");

        let content = content.replace("\r\n", "\n");
        let code = content.split(UNIT_TESTS).next().unwrap();
        assert!(!code.contains(SUITE), "{path} uses {SUITE}");
    }
}

#[test]
fn only_encoding_knows_format() {
    let encoding = Path::new(PROTOCOL).join("encoding");

    for (path, content) in sources(Path::new(PROTOCOL)) {
        if Path::new(&path).starts_with(&encoding) {
            continue;
        }
        for word in FORMAT {
            assert!(!content.contains(word), "{path} uses {word}");
        }
    }
}
