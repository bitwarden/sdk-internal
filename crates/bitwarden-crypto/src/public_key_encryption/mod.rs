//! Public key encryption: [PublicKey] / [PrivateKey] key pairs and [UnsignedSharedKey], a
//! symmetric key encapsulated to a [PublicKey].

use serde_repr::{Deserialize_repr, Serialize_repr};

mod private_key;
pub use private_key::PrivateKey;
pub(crate) use private_key::RawPrivateKey;
mod public_key;
pub use public_key::PublicKey;
pub(crate) use public_key::RawPublicKey;
mod unsigned_shared_key;
pub use unsigned_shared_key::UnsignedSharedKey;

/// Algorithm / public key encryption scheme used for encryption/decryption.
#[derive(Debug, Serialize_repr, Deserialize_repr)]
#[repr(u8)]
pub enum PublicKeyEncryptionAlgorithm {
    /// RSA with OAEP padding and SHA-1 hashing.
    RsaOaepSha1 = 0,
}
