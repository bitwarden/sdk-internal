//! Deterministic CBOR.
//!
//! Structures are CBOR arrays of integers, byte strings, nulls and nested arrays, which have
//! exactly one deterministic encoding.
//! Ref: <https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1>

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, Error, IgnoredAny, SeqAccess, Visitor},
};

pub(super) fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("Writing to a vector does not fail");
    bytes
}

/// Why bytes could not be decoded.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DecodeError {
    /// The structure has another version.
    UnsupportedVersion,
    /// The bytes are not the encoding of the structure.
    Malformed,
}

/// Decodes `bytes`. Returns `None` unless they are the deterministic encoding of a `T`.
pub(super) fn decode<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let value: T = ciborium::from_reader(bytes).ok()?;

    // Rejects trailing bytes and longer-than-needed integers.
    (encode(&value) == bytes).then_some(value)
}

/// Decodes an array whose first element is `version`. The version is read first, as other versions
/// can have other elements.
pub(super) fn decode_versioned<T: Serialize + DeserializeOwned>(
    bytes: &[u8],
    version: u64,
) -> Result<T, DecodeError> {
    let Version(found) = ciborium::from_reader(bytes).map_err(|_| DecodeError::Malformed)?;
    if found != version {
        return Err(DecodeError::UnsupportedVersion);
    }

    decode(bytes).ok_or(DecodeError::Malformed)
}

/// Reads the first element of an array, without storing the other elements.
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
