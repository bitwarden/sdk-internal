#![doc = include_str!("../README.md")]

//! # Pinned heap data
//!
//! This crate uses a `Pin<Box<>>` strategy to ensure data is stored on the heap and not moved
//! around. This pattern is commonly used for `hybrid_array::Array` as it's equivalent to `[u8; N]`
//! which is a Copy type placed on the stack. To keep the compiler from making stack copies when
//! moving this struct around, we use a Box to keep the values on the heap. We also pin the box to
//! make sure that the contents can't be pulled out of the box and moved.

#[cfg(not(feature = "no-memory-hardening"))]
#[global_allocator]
static ALLOC: ZeroizingAllocator<std::alloc::System> = ZeroizingAllocator(std::alloc::System);

mod content_format;
pub use content_format::*;
mod enc_string;
pub use enc_string::EncString;
mod public_key_encryption;
pub use public_key_encryption::{
    PrivateKey, PublicKey, PublicKeyEncryptionAlgorithm, UnsignedSharedKey,
    UnsignedSharedKeyNamespace,
};
pub(crate) use public_key_encryption::{RawPrivateKey, RawPublicKey};
mod error;
pub(crate) use error::Result;
pub use error::{CryptoError, EncodingError};
mod fingerprint;
pub use fingerprint::{Fingerprint, calculate_fingerprint};
pub mod key_slots;
mod keys;
pub use keys::*;
mod rsa;
pub use crate::rsa::RsaKeyPair;
mod stream;
pub use stream::*;
mod util;
pub use util::{generate_random_alphanumeric, generate_random_bytes};
mod wordlist;
pub use wordlist::EFF_LONG_WORD_LIST;
mod store;
pub use store::{CipherSuite, KeyStore, KeyStoreContext};
mod cose;
pub(crate) use cose::CONTENT_TYPE_PADDED_CBOR;
pub use cose::{CoseKeyThumbprint, CoseKeyThumbprintExt, CoseSerializable};
pub mod compat;
pub mod safe;
mod signing;
mod slow_crypto_span;
pub use signing::*;
mod hazmat;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_vectors;
mod traits;
pub use traits::{
    CompositeEncryptable, Decryptable, IdentifyKey, KeySlotId, KeySlotIds, LocalId,
    PrimitiveEncryptable,
};
pub use zeroizing_alloc::ZeroAlloc as ZeroizingAllocator;

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

#[cfg(feature = "uniffi")]
mod uniffi_support;
