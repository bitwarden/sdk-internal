//! The decrypted vault item and key shapes for the staged import. Copies of the types of the same
//! names in `access/wire.rs` (without the `V2`), made to overwrite their contents when dropped.

use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// An RSA private key JWK as it appears on the wire.
///
/// Extra JWK members (`dp`, `dq`, `qi`, `alg`, `kty`, `ext`) are ignored: the CRT values are
/// recomputed from `p` and `q` when the key is built.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct RsaKeyJwkV2 {
    pub kid: String,
    pub e: String,
    pub n: String,
    pub p: String,
    pub q: String,
    pub d: String,
}

/// The decrypted AES key JSON.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct AesKeyJsonV2 {
    pub kid: String,
    pub k: String,
}

/// A decrypted item overview.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemOverviewV2 {
    pub title: Option<String>,
    pub url: Option<String>,
    #[serde(rename = "URLs")]
    pub urls: Option<Vec<VaultItemUrlV2>>,
    pub tags: Option<Vec<String>>,
}

/// A URL entry in an item overview.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemUrlV2 {
    #[serde(rename = "u")]
    pub url: Option<String>,
}

/// Decrypted item details.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemDetailsV2 {
    #[serde(rename = "notesPlain")]
    pub note: Option<String>,
    pub fields: Option<Vec<VaultItemFieldV2>>,
    pub sections: Option<Vec<VaultItemSectionV2>>,
    /// The secret of a Password-category item, which carries no `fields`.
    pub password: Option<String>,
}

/// A designation-based login field (username/password).
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemFieldV2 {
    pub designation: Option<String>,
    pub value: Option<String>,
    pub name: Option<String>,
    /// `T` for text, `P` for password.
    #[serde(rename = "type")]
    pub kind: Option<String>,
}

/// A section of fields. Bitwarden custom fields are a flat list, so only the fields are read.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemSectionV2 {
    pub fields: Option<Vec<VaultItemSectionFieldV2>>,
}

/// A field inside a section. The value `v` can be any JSON type.
#[derive(Deserialize)]
pub struct VaultItemSectionFieldV2 {
    #[serde(rename = "n")]
    pub id: Option<String>,
    #[serde(rename = "t")]
    pub name: Option<String>,
    #[serde(rename = "v")]
    pub value: Option<serde_json::Value>,
    #[serde(rename = "k")]
    pub kind: Option<String>,
    #[serde(rename = "a")]
    pub attributes: Option<VaultItemFieldAttributesV2>,
}

/// Extra attributes on a section field.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemFieldAttributesV2 {
    #[serde(rename = "sshKeyAttributes")]
    pub ssh_key: Option<SshKeyAttributesV2>,
}

/// The SSH key material carried on a `sshKey` field.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SshKeyAttributesV2 {
    #[serde(rename = "privateKey")]
    pub private_key: Option<String>,
    #[serde(rename = "publicKey")]
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
}

// The value of a section field can be any JSON type, which has no `Zeroize`, so this one is
// written by hand: strings are overwritten wherever they sit in the value.
impl Zeroize for VaultItemSectionFieldV2 {
    fn zeroize(&mut self) {
        self.id.zeroize();
        self.name.zeroize();
        if let Some(value) = &mut self.value {
            zeroize_json(value);
        }
        self.value = None;
        self.kind.zeroize();
        self.attributes.zeroize();
    }
}

impl Drop for VaultItemSectionFieldV2 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultItemSectionFieldV2 {}

/// Overwrites every string in a JSON value, object keys included, and leaves null behind.
fn zeroize_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(items) => items.iter_mut().for_each(zeroize_json),
        serde_json::Value::Object(map) => {
            for (mut key, mut item) in std::mem::take(map) {
                key.zeroize();
                zeroize_json(&mut item);
            }
        }
        _ => {}
    }
    *value = serde_json::Value::Null;
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn a_section_field_is_emptied_including_its_json_value() {
        let mut field: VaultItemSectionFieldV2 = serde_json::from_str(
            r#"{"n":"id","t":"Secret","v":{"concealed":"hunter2","list":["a",{"b":"c"}]},"k":"concealed"}"#,
        )
        .expect("a section field");
        assert!(field.value.is_some());

        field.zeroize();

        assert!(field.id.is_none());
        assert!(field.name.is_none());
        assert!(field.value.is_none());
        assert!(field.kind.is_none());
    }

    #[test]
    fn every_string_in_a_json_value_is_overwritten() {
        let mut value = serde_json::json!({"a": "secret", "b": ["x", {"c": "y"}], "n": 1});

        zeroize_json(&mut value);

        assert_eq!(value, serde_json::Value::Null);
    }

    #[test]
    fn details_are_emptied() {
        let mut details: VaultItemDetailsV2 = serde_json::from_str(
            r#"{"notesPlain":"note","password":"pw","fields":[{"value":"v"}]}"#,
        )
        .expect("item details");

        details.zeroize();

        assert!(details.note.is_none());
        assert!(details.password.is_none());
        assert!(details.fields.is_none());
    }

    #[test]
    fn an_aes_key_is_emptied() {
        let mut key: AesKeyJsonV2 =
            serde_json::from_str(r#"{"kid":"mp","k":"c2VjcmV0LWtleS1ieXRlcw"}"#).expect("a key");

        key.zeroize();

        assert!(key.kid.is_empty());
        assert!(key.k.is_empty());
    }

    #[test]
    fn an_rsa_private_key_is_emptied() {
        let mut key: RsaKeyJwkV2 = serde_json::from_str(
            r#"{"kid":"k","e":"AQAB","n":"bW9kdWx1cw","p":"cHJpbWU","q":"cHJpbWU","d":"ZXhwb25lbnQ"}"#,
        )
        .expect("a key");

        key.zeroize();

        for part in [&key.kid, &key.e, &key.n, &key.p, &key.q, &key.d] {
            assert!(part.is_empty());
        }
    }
}
