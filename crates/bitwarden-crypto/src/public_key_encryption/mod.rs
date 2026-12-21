//! Public key encryption: [PublicKey] / [PrivateKey] key pairs and [UnsignedSharedKey], a
//! symmetric key encapsulated to a [PublicKey].

use serde_repr::{Deserialize_repr, Serialize_repr};

use crate::error::{CryptoError, Result};

mod private_key;
pub use private_key::PrivateKey;
pub(crate) use private_key::RawPrivateKey;
mod public_key;
pub use public_key::PublicKey;
pub(crate) use public_key::RawPublicKey;
mod unsigned_shared_key;
pub use unsigned_shared_key::{UnsignedSharedKey, UnsignedSharedKeyNamespace};

/// Algorithm / public key encryption scheme used for encryption/decryption.
#[derive(Debug, PartialEq, Serialize_repr, Deserialize_repr)]
#[repr(u8)]
pub enum PublicKeyEncryptionAlgorithm {
    /// RSA with OAEP padding and SHA-1 hashing.
    RsaOaepSha1 = 0,
    /// id-MLKEM1024-ECDH-P384-SHA3-256 composite KEM
    /// ([draft-ietf-lamps-pq-composite-kem-23](https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23)).
    MlKem1024EcdhP384 = 1,
}

/// First byte of a DER SEQUENCE: SPKI public keys and PKCS#8 private keys.
const DER_SEQUENCE: u8 = 0x30;
/// First bytes of a definite-length CBOR map (major type 5): COSE_Key.
const CBOR_MAP: std::ops::RangeInclusive<u8> = 0xA0..=0xBF;

/// Encoding of a serialized key, identified by its first byte.
enum KeyEncoding {
    Der,
    CoseKey,
}

impl KeyEncoding {
    fn detect(bytes: &[u8]) -> Result<Self> {
        match bytes.first() {
            Some(&DER_SEQUENCE) => Ok(KeyEncoding::Der),
            Some(byte) if CBOR_MAP.contains(byte) => Ok(KeyEncoding::CoseKey),
            _ => Err(CryptoError::InvalidKey),
        }
    }
}
