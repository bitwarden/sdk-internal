#![doc = include_str!("../README.md")]

// Backend driver. Every public module is a thin wrapper over the matching `backend` module, so
// callers never see backend types.
//
//   caller ──► bitwarden_crypto_primitives::<module> ──► backend::<module> ──► RustCrypto
//
// `sha3_tuple_hash` has no backend module. It is built on `sha3_256`.
mod rustcrypto;
use rustcrypto as backend;

mod error;
#[cfg(test)]
mod test_vectors;
pub use error::Error;

#[macro_use]
mod hash_module;
#[macro_use]
mod ml_kem_module;
#[macro_use]
mod nist_curve_module;

pub mod aes_cbc;
pub mod aes_gcm;
pub mod argon2;
pub mod ed25519;
pub mod hkdf;
pub mod hmac;
pub mod kmac256;
pub mod ml_dsa_44;
pub mod ml_dsa_65;
pub mod ml_dsa_87;
pub mod ml_kem_1024;
pub mod ml_kem_768;
pub mod p256;
pub mod p384;
pub mod p521;
pub mod pbkdf2;
pub mod random;
pub mod ristretto255;
pub mod rsa;
pub mod sha1;
pub mod sha256;
pub mod sha384;
pub mod sha3_256;
pub mod sha3_tuple_hash;
pub mod sha512;
pub mod xaes_256_gcm;
pub mod xchacha20_poly1305;
