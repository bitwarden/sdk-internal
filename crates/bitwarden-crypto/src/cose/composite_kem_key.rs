//! COSE_Key encoding of composite ML-KEM keys, using the AKP key type
//! ([RFC 9964](https://datatracker.ietf.org/doc/rfc9964/)):
//!
//! ```text
//! {
//!    1 (kty):     7 (AKP),
//!    2 (kid):     16-byte key ID,
//!    3 (alg):     ALG_MLKEM1024_P384,
//!    4 (key_ops): [7 (derive key)]       ; private keys only
//!   -1 (pub):     mlkemPK || tradPK,
//!   -2 (priv):    mlkemSeed || tradSK     ; private keys only
//! }
//! ```

use std::collections::BTreeSet;

use ciborium::Value;
use coset::{
    CborSerializable, CoseKey, CoseKeyBuilder, KeyOperation, Label, RegisteredLabel,
    RegisteredLabelWithPrivate,
    iana::{self, AkpKeyParameter, EnumI64},
};
use zeroize::Zeroizing;

use crate::{CryptoError, KEY_ID_SIZE, cose::ALG_MLKEM1024_P384, keys::KeyId};

/// Composite ML-KEM public key as a COSE_Key.
pub(crate) struct CompositeKemCosePublicKey {
    pub(crate) key_id: KeyId,
    pub(crate) public: Vec<u8>,
}

impl CompositeKemCosePublicKey {
    /// Encodes the COSE_Key.
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode(&self.key_id, &self.public, None).to_vec()
    }

    /// Decodes a COSE_Key, rejecting a `priv` parameter.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (key_id, public, _) = decode(bytes, KeyType::Public)?;
        Ok(Self { key_id, public })
    }
}

/// Composite ML-KEM private key as a COSE_Key.
pub(crate) struct CompositeKemCosePrivateKey {
    pub(crate) key_id: KeyId,
    pub(crate) public: Vec<u8>,
    pub(crate) private: Zeroizing<Vec<u8>>,
}

impl CompositeKemCosePrivateKey {
    /// Encodes the COSE_Key.
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        encode(&self.key_id, &self.public, Some(&self.private))
    }

    /// Decodes a COSE_Key, requiring a `priv` parameter.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (key_id, public, private) = decode(bytes, KeyType::Private)?;
        let private = private.ok_or(CryptoError::InvalidKey)?;
        Ok(Self {
            key_id,
            public,
            private,
        })
    }
}

/// Which half of the key pair a COSE_Key holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyType {
    Public,
    Private,
}

/// The `key_ops` of a COSE_Key holding `key_type`: `derive key` for a private key, none for a
/// public key. Follows the ECDH rules of
/// [RFC 9053 §6.3.1](https://www.rfc-editor.org/rfc/rfc9053.html#section-6.3.1).
fn key_ops(key_type: KeyType) -> BTreeSet<KeyOperation> {
    match key_type {
        KeyType::Public => BTreeSet::new(),
        KeyType::Private => BTreeSet::from([KeyOperation::Assigned(iana::KeyOperation::DeriveKey)]),
    }
}

/// Decoded `kid`, `pub` and `priv` parameters.
type Params = (KeyId, Vec<u8>, Option<Zeroizing<Vec<u8>>>);

/// Encodes a composite ML-KEM COSE_Key. `private` is set for private keys.
fn encode(key_id: &KeyId, public: &[u8], private: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    let mut builder = CoseKeyBuilder::new()
        .key_type(iana::KeyType::AKP)
        .key_id(key_id.into())
        .param(AkpKeyParameter::Pub.to_i64(), Value::Bytes(public.to_vec()));

    if let Some(private) = private {
        builder = builder.param(
            AkpKeyParameter::Priv.to_i64(),
            Value::Bytes(private.to_vec()),
        );
    }

    let key_type = match private {
        Some(_) => KeyType::Private,
        None => KeyType::Public,
    };

    let mut cose_key = builder.build();
    cose_key.alg = Some(RegisteredLabelWithPrivate::PrivateUse(ALG_MLKEM1024_P384));
    cose_key.key_ops = key_ops(key_type);

    Zeroizing::new(
        cose_key
            .to_vec()
            .expect("composite KEM COSE_Key is always serializable"),
    )
}

/// Decodes a composite ML-KEM COSE_Key holding `key_type`.
///
/// Rejects trailing bytes, non-canonical encodings, other key types or algorithms, `key_ops`
/// other than those of [`key_ops`], `base_iv`, unknown parameters, and a `priv` parameter in a
/// public key.
fn decode(bytes: &[u8], key_type: KeyType) -> Result<Params, CryptoError> {
    let cose_key = CoseKey::from_slice(bytes).map_err(|_| CryptoError::InvalidKey)?;

    let reencoded = Zeroizing::new(
        cose_key
            .clone()
            .to_vec()
            .map_err(|_| CryptoError::InvalidKey)?,
    );
    if reencoded.as_slice() != bytes {
        return Err(CryptoError::InvalidKey);
    }

    if cose_key.kty != RegisteredLabel::Assigned(iana::KeyType::AKP)
        || cose_key.alg != Some(RegisteredLabelWithPrivate::PrivateUse(ALG_MLKEM1024_P384))
        || cose_key.key_ops != key_ops(key_type)
        || !cose_key.base_iv.is_empty()
    {
        return Err(CryptoError::InvalidKey);
    }

    let key_id: [u8; KEY_ID_SIZE] = cose_key
        .key_id
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey)?;

    let mut public = None;
    let mut private = None;
    for (label, value) in cose_key.params {
        let Label::Int(label) = label else {
            return Err(CryptoError::InvalidKey);
        };
        let Value::Bytes(value) = value else {
            return Err(CryptoError::InvalidKey);
        };

        match AkpKeyParameter::from_i64(label) {
            Some(AkpKeyParameter::Pub) if public.is_none() => public = Some(value),
            Some(AkpKeyParameter::Priv) if private.is_none() && key_type == KeyType::Private => {
                private = Some(Zeroizing::new(value))
            }
            _ => return Err(CryptoError::InvalidKey),
        }
    }

    if key_type == KeyType::Private && private.is_none() {
        return Err(CryptoError::InvalidKey);
    }

    Ok((
        KeyId::from(key_id),
        public.ok_or(CryptoError::InvalidKey)?,
        private,
    ))
}

#[cfg(test)]
mod tests {
    use bitwarden_encoding::B64;
    use serde::Deserialize;

    use super::*;

    /// A composite key pair encoded as COSE_Keys, from `composite_kem_key_test_vectors.json`.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CoseKeyVector {
        tc_id: String,
        key_id: String,
        public_key: B64,
        private_key: B64,
    }

    /// A raw key pair from draft-ietf-lamps-pq-composite-kem-24 Appendix G.
    #[derive(Deserialize)]
    struct RawKeyPair {
        #[serde(rename = "tcId")]
        tc_id: String,
        ek: B64,
        dk: B64,
    }

    /// The COSE_Key vector, its key ID, and the raw key pair it encodes.
    fn vector() -> (CoseKeyVector, KeyId, RawKeyPair) {
        let vector: CoseKeyVector =
            serde_json::from_str(include_str!("composite_kem_key_test_vectors.json"))
                .expect("COSE_Key vector is valid JSON");
        let raw = serde_json::from_str::<Vec<RawKeyPair>>(include_str!(
            "../hazmat/composite_kem/test_vectors_24.json"
        ))
        .expect("composite KEM vectors are valid JSON")
        .into_iter()
        .find(|raw| raw.tc_id == vector.tc_id)
        .expect("COSE_Key vector names a composite KEM vector");
        let key_id = KeyId::try_from(
            hex::decode(&vector.key_id)
                .expect("key ID is hex")
                .as_slice(),
        )
        .expect("key ID is 16 bytes");

        (vector, key_id, raw)
    }

    #[test]
    fn public_key_vector_decodes() {
        let (vector, key_id, raw) = vector();

        let key = CompositeKemCosePublicKey::decode(vector.public_key.as_bytes()).unwrap();

        assert_eq!(key.key_id, key_id);
        assert_eq!(key.public, raw.ek.as_bytes());
    }

    #[test]
    fn public_key_vector_encodes() {
        let (vector, key_id, raw) = vector();

        let encoded = CompositeKemCosePublicKey {
            key_id,
            public: raw.ek.as_bytes().to_vec(),
        }
        .encode();

        assert_eq!(encoded, vector.public_key.as_bytes());
    }

    #[test]
    fn private_key_vector_decodes() {
        let (vector, key_id, raw) = vector();

        let key = CompositeKemCosePrivateKey::decode(vector.private_key.as_bytes()).unwrap();

        assert_eq!(key.key_id, key_id);
        assert_eq!(key.public, raw.ek.as_bytes());
        assert_eq!(key.private.as_slice(), raw.dk.as_bytes());
    }

    #[test]
    fn private_key_vector_encodes() {
        let (vector, key_id, raw) = vector();

        let encoded = CompositeKemCosePrivateKey {
            key_id,
            public: raw.ek.as_bytes().to_vec(),
            private: Zeroizing::new(raw.dk.as_bytes().to_vec()),
        }
        .encode();

        assert_eq!(encoded.as_slice(), vector.private_key.as_bytes());
    }

    #[test]
    fn public_key_round_trips() {
        let (_, key_id, raw) = vector();
        let key = CompositeKemCosePublicKey {
            key_id,
            public: raw.ek.as_bytes().to_vec(),
        };

        let decoded = CompositeKemCosePublicKey::decode(&key.encode()).unwrap();

        assert_eq!(decoded.key_id, key.key_id);
        assert_eq!(decoded.public, key.public);
    }

    #[test]
    fn private_key_round_trips() {
        let (_, key_id, raw) = vector();
        let key = CompositeKemCosePrivateKey {
            key_id,
            public: raw.ek.as_bytes().to_vec(),
            private: Zeroizing::new(raw.dk.as_bytes().to_vec()),
        };

        let decoded = CompositeKemCosePrivateKey::decode(&key.encode()).unwrap();

        assert_eq!(decoded.key_id, key.key_id);
        assert_eq!(decoded.public, key.public);
        assert_eq!(decoded.private, key.private);
    }

    /// Re-encodes `bytes` with its `key_ops` replaced by `key_ops`.
    fn with_key_ops(bytes: &[u8], key_ops: BTreeSet<KeyOperation>) -> Vec<u8> {
        let mut cose_key = CoseKey::from_slice(bytes).unwrap();
        cose_key.key_ops = key_ops;
        cose_key.to_vec().unwrap()
    }

    #[test]
    fn private_key_decode_rejects_missing_derive_key() {
        let (vector, _, _) = vector();
        let encoded = with_key_ops(vector.private_key.as_bytes(), BTreeSet::new());

        assert!(CompositeKemCosePrivateKey::decode(&encoded).is_err());
    }

    #[test]
    fn private_key_decode_rejects_other_key_ops() {
        let (vector, _, _) = vector();
        let encoded = with_key_ops(
            vector.private_key.as_bytes(),
            BTreeSet::from([
                KeyOperation::Assigned(iana::KeyOperation::DeriveKey),
                KeyOperation::Assigned(iana::KeyOperation::Decrypt),
            ]),
        );

        assert!(CompositeKemCosePrivateKey::decode(&encoded).is_err());
    }

    #[test]
    fn public_key_decode_rejects_key_ops() {
        let (vector, _, _) = vector();
        let encoded = with_key_ops(
            vector.public_key.as_bytes(),
            BTreeSet::from([KeyOperation::Assigned(iana::KeyOperation::DeriveKey)]),
        );

        assert!(CompositeKemCosePublicKey::decode(&encoded).is_err());
    }

    #[test]
    fn public_key_decode_rejects_private_key() {
        let (vector, _, _) = vector();

        assert!(CompositeKemCosePublicKey::decode(vector.private_key.as_bytes()).is_err());
    }

    #[test]
    fn private_key_decode_rejects_public_key() {
        let (vector, _, _) = vector();

        assert!(CompositeKemCosePrivateKey::decode(vector.public_key.as_bytes()).is_err());
    }
}
