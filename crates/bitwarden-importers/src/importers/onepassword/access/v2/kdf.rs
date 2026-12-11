//! Master-key derivation for the staged import. A copy of `derive_master_key` and `legacy_password`
//! in `access/kdf.rs` (with `AccountKey::combine_with`) that overwrites the key, its intermediate
//! values and the password it derives from, instead of leaving them behind. The primitives it calls
//! are the originals.

use std::num::NonZeroU32;

use bitwarden_crypto_primitives::sha256;
use data_encoding::BASE64URL_NOPAD;
use zeroize::Zeroizing;

use super::super::{
    account_key::AccountKey,
    error::OnePasswordError,
    kdf::{hkdf_sha256, normalize_password, normalize_username, pbes2, validate_pbes2},
};

/// The legacy `PBES2-` stand-in for the password, hashed raw and never normalized.
fn legacy_password(username: &str, password: &str) -> Zeroizing<String> {
    let digest = Zeroizing::new(match password.is_empty() {
        true => String::new(),
        false => BASE64URL_NOPAD.encode(&sha256::digest(password.as_bytes())),
    });
    Zeroizing::new(format!("{username}:{}", digest.as_str()))
}

/// Derives the 32-byte master unlock key (kid `"mp"`), dispatching on the algorithm prefix the way
/// the web client's `Auk.deriveKdfBytes` does.
pub(super) fn derive_master_key(
    algorithm: &str,
    iterations: u32,
    salt: &[u8],
    username: &str,
    password: &str,
    account_key: &AccountKey,
) -> Result<Zeroizing<[u8; 32]>, OnePasswordError> {
    validate_pbes2(algorithm)?;

    let username = normalize_username(username);

    // The legacy algorithm has never been observed in the wild, but the web client still implements
    // it.
    let is_legacy = algorithm.starts_with("PBES2-");

    let k1;
    let salt = if is_legacy {
        salt
    } else {
        k1 = Zeroizing::new(hkdf_sha256(algorithm, salt, username.as_bytes()));
        &k1[..]
    };

    let password = if is_legacy {
        legacy_password(&username, password)
    } else {
        Zeroizing::new(normalize_password(password).into_owned())
    };

    let iterations = NonZeroU32::new(iterations).ok_or(OnePasswordError::Parse)?;
    let k2 = Zeroizing::new(pbes2(&password, salt, iterations));

    Ok(combine(account_key, &k2))
}

/// XORs the account key's hash with `bytes`, as `AccountKey::combine_with` does.
fn combine(account_key: &AccountKey, bytes: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut combined = Zeroizing::new(account_key.hash());
    for (byte, other) in combined.iter_mut().zip(bytes) {
        *byte ^= other;
    }
    combined
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use data_encoding::HEXLOWER;
    use serde::Deserialize;

    use super::*;

    /// Vectors generated from the 1P web client itself, see the fixture's `note`.
    #[derive(Deserialize)]
    struct Vectors {
        params: VectorParams,
        cases: Vec<Vector>,
    }

    #[derive(Deserialize)]
    struct VectorParams {
        username: String,
        account_key: String,
        salt_b64url: String,
        iterations: u32,
    }

    #[derive(Deserialize)]
    struct Vector {
        name: String,
        password: String,
        keys: BTreeMap<String, String>,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!("../fixtures/master-key-vectors.json"))
            .expect("the vectors parse")
    }

    fn derive_vector(params: &VectorParams, case: &Vector, algorithm: &str) -> [u8; 32] {
        let salt = BASE64URL_NOPAD
            .decode(params.salt_b64url.as_bytes())
            .expect("valid salt");
        let account_key = AccountKey::parse(&params.account_key).expect("valid account key");

        *derive_master_key(
            algorithm,
            params.iterations,
            &salt,
            &params.username,
            &case.password,
            &account_key,
        )
        .expect("derivation succeeds")
    }

    #[test]
    fn derive_master_key_matches_the_web_client() {
        let Vectors { params, cases } = vectors();
        for case in &cases {
            assert!(!case.keys.is_empty(), "{} has no keys", case.name);
            for (algorithm, expected) in &case.keys {
                assert_eq!(
                    &HEXLOWER.encode(&derive_vector(&params, case, algorithm)),
                    expected,
                    "{} with {algorithm}",
                    case.name
                );
            }
        }
    }

    /// The staged derivation must give exactly what the original gives, for every vector.
    #[test]
    fn it_gives_the_same_key_as_the_original_derivation() {
        let Vectors { params, cases } = vectors();
        let account_key = AccountKey::parse(&params.account_key).expect("valid account key");
        let salt = BASE64URL_NOPAD
            .decode(params.salt_b64url.as_bytes())
            .expect("valid salt");
        for case in &cases {
            for algorithm in case.keys.keys() {
                let original = super::super::super::kdf::derive_master_key(
                    algorithm,
                    params.iterations,
                    &salt,
                    &params.username,
                    &case.password,
                    &account_key,
                )
                .expect("the original derives");

                assert_eq!(
                    derive_vector(&params, case, algorithm),
                    original,
                    "{} with {algorithm}",
                    case.name
                );
            }
        }
    }

    /// `PBES2g-` normalizes, so the same password typed two ways unlocks the same account. The
    /// legacy prefix hashes the raw bytes instead, and stays sensitive to the spelling.
    #[test]
    fn only_the_modern_prefix_is_blind_to_the_unicode_spelling() {
        let Vectors { params, cases } = vectors();
        let find = |name: &str| {
            cases
                .iter()
                .find(|case| case.name == name)
                .unwrap_or_else(|| panic!("{name} is in the fixture"))
        };
        let precomposed = find("precomposed_e_acute");
        let decomposed = find("decomposed_e_acute");

        for algorithm in precomposed.keys.keys() {
            let one = derive_vector(&params, precomposed, algorithm);
            let other = derive_vector(&params, decomposed, algorithm);
            match algorithm.starts_with("PBES2g-") {
                true => assert_eq!(one, other, "{algorithm}"),
                false => assert_ne!(one, other, "{algorithm}"),
            }
        }
    }
}
