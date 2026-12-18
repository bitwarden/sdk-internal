//! RustCrypto backend driver. Each submodule mirrors one public module of the crate.

pub(crate) mod aes_cbc;
pub(crate) mod aes_gcm;
pub(crate) mod argon2;
pub(crate) mod digest;
pub(crate) mod ed25519;
pub(crate) mod hkdf;
pub(crate) mod hmac;
pub(crate) mod kmac256;
pub(crate) mod ml_dsa;
pub(crate) mod ml_dsa_44;
pub(crate) mod ml_dsa_65;
pub(crate) mod ml_dsa_87;
#[macro_use]
pub(crate) mod ml_kem;
pub(crate) mod ml_kem_1024;
pub(crate) mod ml_kem_768;
#[macro_use]
pub(crate) mod nist_curve;
pub(crate) mod p256;
pub(crate) mod p384;
pub(crate) mod p521;
pub(crate) mod pbkdf2;
pub(crate) mod random;
pub(crate) mod ristretto255;
pub(crate) mod rsa;
pub(crate) mod xaes_256_gcm;
pub(crate) mod xchacha20_poly1305;
