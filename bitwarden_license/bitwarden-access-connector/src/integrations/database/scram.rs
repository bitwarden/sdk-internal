//! SCRAM-SHA-256 verifiers in the form PostgreSQL stores in `pg_authid.rolpassword` (RFC 5802,
//! RFC 7677), computed here so the server only ever receives the verifier.

use std::{fmt, num::NonZeroU32};

use bitwarden_crypto_primitives::{
    hmac::{HashAlg, hmac},
    pbkdf2::pbkdf2_hmac_sha256,
    sha256,
};
use bitwarden_encoding::B64;
use rand::RngExt as _;

/// PostgreSQL's salt length for the verifiers it makes itself.
const SALT_LEN: usize = 16;

/// PostgreSQL's default `scram_iterations`, and the fixed count before version 16.
pub(super) const DEFAULT_ITERATIONS: NonZeroU32 = NonZeroU32::new(4096).expect("non-zero");

/// `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`, with base64 salt and keys.
///
/// The text holds only base64 characters, digits, `$` and `:`, so it needs no escaping in a
/// string literal. PostgreSQL stores a value of this shape as is instead of hashing it.
pub(super) struct ScramVerifier(String);

impl ScramVerifier {
    /// A verifier of `password` with a random salt.
    pub(super) fn make(password: &str, iterations: NonZeroU32) -> Self {
        let salt: [u8; SALT_LEN] = bitwarden_random::rng().random();
        Self::derive(password, &salt, iterations)
    }

    fn derive(password: &str, salt: &[u8; SALT_LEN], iterations: NonZeroU32) -> Self {
        // The server and libpq prepare the password with SASLprep, and use it unprepared when it
        // holds a character SASLprep prohibits; logins do the same, so the verifier must match.
        let prepared = stringprep::saslprep(password).unwrap_or(password.into());
        let mut salted = [0u8; sha256::DIGEST_LEN];
        pbkdf2_hmac_sha256(prepared.as_bytes(), salt, iterations, &mut salted);
        let client_key = hmac(HashAlg::Sha256, &salted, b"Client Key");
        let stored_key = sha256::digest(&client_key);
        let server_key = hmac(HashAlg::Sha256, &salted, b"Server Key");
        Self(format!(
            "SCRAM-SHA-256${iterations}:{}${}:{}",
            B64::from(salt.as_slice()),
            B64::from(stored_key.as_slice()),
            B64::from(server_key),
        ))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The verifier is derived from the password, so it stays out of debug output.
impl fmt::Debug for ScramVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScramVerifier")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: [u8; SALT_LEN] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    /// The known answer from rust-postgres's `postgres-protocol`, which matches what PostgreSQL's
    /// own `pg_be_scram_build_secret` produces for the same salt.
    const SECRET_VERIFIER: &str = "SCRAM-SHA-256$4096:AQIDBAUGBwgJCgsMDQ4PEA==$\
        8rrDg00OqaiWXJ7p+sCgHEIaBSHY89ZJl3mfIsf32oY=:05L1f+yZbiN8O0AnO40Og85NNRhvzTS57naKRWCcsIA=";

    fn derive(password: &str) -> String {
        ScramVerifier::derive(password, &SALT, DEFAULT_ITERATIONS).0
    }

    #[test]
    fn verifier_test_vector() {
        assert_eq!(derive("secret"), SECRET_VERIFIER);
    }

    #[test]
    fn the_iteration_count_is_part_of_the_verifier() {
        let iterations = NonZeroU32::new(8192).unwrap();
        let verifier = ScramVerifier::derive("secret", &SALT, iterations).0;
        assert!(verifier.starts_with("SCRAM-SHA-256$8192:AQIDBAUGBwgJCgsMDQ4PEA==$"));
        assert_ne!(verifier, SECRET_VERIFIER);
    }

    #[test]
    fn the_password_is_prepared_with_saslprep() {
        // A soft hyphen maps to nothing and a no-break space to a space.
        assert_eq!(derive("sec\u{AD}ret"), SECRET_VERIFIER);
        assert_eq!(derive("a\u{A0}b"), derive("a b"));
        // A prohibited character keeps the password as it is instead of failing.
        assert_ne!(derive("a\u{7}b"), derive("ab"));
    }

    #[test]
    fn hash_shaped_passwords_are_hashed_like_any_other() {
        for password in ["md50123456789abcdef0123456789abcdef", SECRET_VERIFIER] {
            let verifier = derive(password);
            assert_ne!(verifier, password);
            assert!(verifier.starts_with("SCRAM-SHA-256$4096:AQIDBAUGBwgJCgsMDQ4PEA==$"));
        }
    }

    #[test]
    fn each_verifier_has_its_own_salt() {
        let a = ScramVerifier::make("secret", DEFAULT_ITERATIONS);
        let b = ScramVerifier::make("secret", DEFAULT_ITERATIONS);
        assert_ne!(a.as_str(), b.as_str());
        let salt = a.as_str().split(['$', ':']).nth(2).unwrap();
        assert_eq!(B64::try_from(salt).unwrap().as_bytes().len(), SALT_LEN);
        assert!(
            a.as_str()
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+/=$:-".contains(c))
        );
    }

    #[test]
    fn debug_holds_no_verifier() {
        assert_eq!(
            format!("{:?}", ScramVerifier::make("secret", DEFAULT_ITERATIONS)),
            "ScramVerifier"
        );
    }
}
