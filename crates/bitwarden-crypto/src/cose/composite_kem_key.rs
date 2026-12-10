//! COSE_Key encoding of composite ML-KEM keys, using the AKP key type
//! ([RFC 9964](https://datatracker.ietf.org/doc/rfc9964/)):
//!
//! ```text
//! {
//!    1 (kty):  7 (AKP),
//!    2 (kid):  16-byte key ID,
//!    3 (alg):  ALG_MLKEM1024_P384,
//!   -1 (pub):  mlkemPK || tradPK,
//!   -2 (priv): mlkemSeed || tradSK     ; private keys only
//! }
//! ```

use ciborium::Value;
use coset::{
    CborSerializable, CoseKey, CoseKeyBuilder, Label, RegisteredLabel, RegisteredLabelWithPrivate,
    iana::{AkpKeyParameter, EnumI64, KeyType},
};
use zeroize::Zeroizing;

use crate::{CryptoError, KEY_ID_SIZE, cose::ALG_MLKEM1024_P384, keys::KeyId};

/// Which half of the key pair a COSE_Key holds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyPart {
    Public,
    Private,
}

/// Decoded parameters of a composite ML-KEM COSE_Key.
pub(crate) struct CompositeKemCoseKey {
    pub(crate) key_id: KeyId,
    pub(crate) public: Vec<u8>,
    pub(crate) private: Option<Zeroizing<Vec<u8>>>,
}

/// Encodes a composite ML-KEM COSE_Key. `private` is set for private keys.
pub(crate) fn encode(key_id: &KeyId, public: &[u8], private: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    let mut builder = CoseKeyBuilder::new()
        .key_type(KeyType::AKP)
        .key_id(key_id.into())
        .param(AkpKeyParameter::Pub.to_i64(), Value::Bytes(public.to_vec()));

    if let Some(private) = private {
        builder = builder.param(
            AkpKeyParameter::Priv.to_i64(),
            Value::Bytes(private.to_vec()),
        );
    }

    let mut cose_key = builder.build();
    cose_key.alg = Some(RegisteredLabelWithPrivate::PrivateUse(ALG_MLKEM1024_P384));

    Zeroizing::new(
        cose_key
            .to_vec()
            .expect("composite KEM COSE_Key is always serializable"),
    )
}

/// Decodes a composite ML-KEM COSE_Key holding `part`.
///
/// Rejects trailing bytes, non-canonical encodings, other key types or algorithms, `key_ops`,
/// `base_iv`, unknown parameters, and a `priv` parameter in a public key.
pub(crate) fn decode(bytes: &[u8], part: KeyPart) -> Result<CompositeKemCoseKey, CryptoError> {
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

    if cose_key.kty != RegisteredLabel::Assigned(KeyType::AKP)
        || cose_key.alg != Some(RegisteredLabelWithPrivate::PrivateUse(ALG_MLKEM1024_P384))
        || !cose_key.key_ops.is_empty()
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
            Some(AkpKeyParameter::Priv) if private.is_none() && part == KeyPart::Private => {
                private = Some(Zeroizing::new(value))
            }
            _ => return Err(CryptoError::InvalidKey),
        }
    }

    if part == KeyPart::Private && private.is_none() {
        return Err(CryptoError::InvalidKey);
    }

    Ok(CompositeKemCoseKey {
        key_id: KeyId::from(key_id),
        public: public.ok_or(CryptoError::InvalidKey)?,
        private,
    })
}
