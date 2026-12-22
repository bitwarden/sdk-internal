//! Encoding and hashing of the structures a trust log commits to.
//!
//! Structures are CBOR arrays of integers, byte strings, nulls and nested arrays, which have
//! exactly one deterministic encoding.
//! Ref: <https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1>

use bitwarden_crypto_primitives::sha256;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, Error, IgnoredAny, SeqAccess, Visitor},
};

pub(crate) const HASH_SIZE: usize = 32;

/// Converts a field-less enum to and from its integer value.
macro_rules! int_enum {
    ($name:ident { $($variant:ident = $value:literal),+ $(,)? }) => {
        impl From<$name> for u8 {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant => $value,)+
                }
            }
        }

        impl TryFrom<u8> for $name {
            type Error = &'static str;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                match value {
                    $($value => Ok($name::$variant),)+
                    _ => Err(concat!("unknown ", stringify!($name))),
                }
            }
        }
    };
}
pub(crate) use int_enum;

/// Separates the hashes of different structures.
#[derive(Clone, Copy)]
pub(crate) enum HashDomain {
    OuterLink,
    InnerMessage,
    CentralLogEntry,
}

impl HashDomain {
    // The terminating zero byte keeps one domain from being a prefix of another.
    fn prefix(self) -> &'static [u8] {
        match self {
            HashDomain::OuterLink => b"bitwarden-trust-log-v1-outer-link\0",
            HashDomain::InnerMessage => b"bitwarden-trust-log-v1-inner-message\0",
            HashDomain::CentralLogEntry => b"bitwarden-trust-log-v1-central-log-entry\0",
        }
    }
}

/// Returns `SHA-256(domain || bytes)`.
pub(crate) fn hash(domain: HashDomain, bytes: &[u8]) -> [u8; HASH_SIZE] {
    sha256::digest(&[domain.prefix(), bytes].concat())
}

pub(crate) fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("Writing to a vector does not fail");
    bytes
}

/// Decodes `bytes`. Returns `None` unless they are the deterministic encoding of a `T`.
pub(crate) fn decode<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let value: T = ciborium::from_reader(bytes).ok()?;

    // Rejects trailing bytes and longer-than-needed integers.
    (encode(&value) == bytes).then_some(value)
}

/// Returns the first element of an encoded array, without storing the other elements.
pub(crate) fn decode_version(bytes: &[u8]) -> Option<u64> {
    let Version(version) = ciborium::from_reader(bytes).ok()?;
    Some(version)
}

struct Version(u64);

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(VersionVisitor)
    }
}

struct VersionVisitor;

impl<'de> Visitor<'de> for VersionVisitor {
    type Value = Version;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an array starting with a version")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut fields: A) -> Result<Self::Value, A::Error> {
        let version = fields
            .next_element()?
            .ok_or_else(|| A::Error::invalid_length(0, &self))?;

        while fields.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Version(version))
    }
}
