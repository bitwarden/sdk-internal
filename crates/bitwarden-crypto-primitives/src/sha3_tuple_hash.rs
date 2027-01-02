//! # SHA3-TupleHash
//!
//! Hashes a list of byte strings into one 32-byte hash with SHA3-256 ([FIPS 202]):
//!
//! ```text
//!   encode(x)               = uint64_be(length of x in bytes) || x
//!   hash_tuple(x1, ..., xn) = SHA3-256(encode(x1) || ... || encode(xn))
//! ```
//!
//! The list can be empty, and so can each value. For example, `hash_tuple("ab", "c")` is the
//! SHA3-256 hash of these bytes:
//!
//! ```text
//!   00 00 00 00 00 00 00 02  61 62     "ab"
//!   00 00 00 00 00 00 00 01  63        "c"
//! ```
//!
//! # Why length prefixes
//!
//! Plain concatenation loses the boundaries between the values:
//!
//! ```text
//!   "ab" || "c"  =  "abc"  =  "a" || "bc"
//! ```
//!
//! All three would have the same hash. The length prefix of each value keeps the boundaries.
//!
//! # Collision resistance
//!
//! A collision of `hash_tuple` is a collision of SHA3-256.
//!
//! The encoding of a list can be decoded in only one way. Starting at the first byte, read 8 bytes
//! as the length, then read that many bytes as the value, and repeat until no bytes are left. This
//! returns the original list, including the number of values. Two different lists therefore have
//! different encodings, also if they differ in the number of values. If their hashes are equal, the
//! two encodings are a SHA3-256 collision.
//!
//! SHA3-256 has 128 bits of collision resistance ([FIPS 202], appendix A.1).
//!
//! Only the list itself is encoded. Callers that hash several lists of variable length, or values
//! of different types, have to encode that structure in the values.
//!
//! # Domain separation
//!
//! Equal lists have equal hashes, whatever they are used for. To separate two uses, pass a
//! different constant as the first value of each:
//!
//! ```
//! use bitwarden_crypto_primitives::sha3_tuple_hash::hash_tuple;
//!
//! let id = 2u64.to_be_bytes();
//!
//! let user = hash_tuple(&[b"bitwarden.com/example/v1/user", &id]);
//! let organization = hash_tuple(&[b"bitwarden.com/example/v1/organization", &id]);
//!
//! assert_ne!(user, organization);
//! ```
//!
//! This separates a use only from other uses of `hash_tuple` that also start with their own
//! constant. It does not separate it from data that is hashed with SHA3-256 directly:
//! `hash_tuple(x)` is `SHA3-256(encode(x))`.
//!
//! # No key
//!
//! `hash_tuple` has no key, and anyone can compute it:
//!
//! - It is not a MAC. Use [`hmac`](crate::hmac) or [`kmac256`](crate::kmac256) to authenticate
//!   data.
//! - It does not hide values that can be guessed. An attacker can hash each guess and compare.
//!
//! # Difference from NIST TupleHash
//!
//! This is not the TupleHash of [SP 800-185], and the outputs differ. NIST TupleHash has the same
//! goal, but is built on cSHAKE. It encodes lengths in bits with a variable-length prefix, appends
//! the output length, and has a customization string for domain separation.
//!
//! `hash_tuple` uses SHA3-256 because more cryptographic libraries implement it than cSHAKE or
//! TupleHash.
//!
//! [FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final
//! [SP 800-185]: https://csrc.nist.gov/pubs/sp/800/185/final

use crate::sha3_256::{DIGEST_LEN, Sha3_256};

/// Hashes `values`, in order, into one 32-byte hash:
///
/// ```text
/// SHA3-256(encode(values[0]) || encode(values[1]) || ...)
/// encode(x) = uint64_be(length of x in bytes) || x
/// ```
///
/// Different lists have different SHA3-256 inputs. See the [module documentation](self) for domain
/// separation and security.
pub fn hash_tuple(values: &[&[u8]]) -> [u8; DIGEST_LEN] {
    let mut hasher = Sha3_256::new();

    for value in values {
        hasher.update(&(value.len() as u64).to_be_bytes());
        hasher.update(value);
    }

    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `uint64_be(2)`.
    const TWO: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 2];

    /// Values and their hash, generated with Python's `hashlib`:
    ///
    /// ```python
    /// def hash_tuple(*values):
    ///     data = b"".join(len(x).to_bytes(8, "big") + x for x in values)
    ///     return hashlib.sha3_256(data).hexdigest()
    /// ```
    const VECTORS: &[(&[&[u8]], &str)] = &[
        // No values: the SHA3-256 hash of the empty string.
        (
            &[],
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        ),
        // Empty values.
        (
            &[b""],
            "48dda5bbe9171a6656206ec56c595c5834b6cf38c5fe71bcb44fe43833aee9df",
        ),
        (
            &[b"", b""],
            "61664696888a110278ff672620c85217e69aa662a83304052f1014d395f545bf",
        ),
        // The same bytes, split differently.
        (
            &[b"ab", b"c"],
            "d1180c60612725675a8aca41baf38c1c605ad4e56a7d995425e62cd38e95191c",
        ),
        (
            &[b"a", b"bc"],
            "7bfe78f5d90de64160e90257ccf2ace9c5b83dd762334364cd12ccbd1c48f0b1",
        ),
        (
            &[b"abc"],
            "77bc2ec7d651f614ef9428ec90de418c223e9186d9839b7947c95d976a540426",
        ),
        // Text and an integer.
        (
            &[b"user", TWO],
            "0a8376ba8c27e1c72f3c8a04179f5116d2a13748f0314aa447d601aee3fcf013",
        ),
        // A domain string as the first value.
        (
            &[b"bitwarden.com/example/v1/user-key", b"user", TWO],
            "b17709e04d3cbe565e70316a7c7cba9a6aeb556552a501f3c5e19cb763bad3b4",
        ),
        // Prefix and value fill one 136-byte SHA3-256 block.
        (
            &[&[0xa3; 128]],
            "a282b9ccb747a6185cdbe4653a32af1d13d7e01ba9d4ad066cb8b519fe6e32b3",
        ),
        // A value longer than one block.
        (
            &[&[0xa3; 200]],
            "e5200243a7136d46498b4c227c171b13674bc1df5231b843eb46449bf7c837fe",
        ),
    ];

    #[test]
    fn known_answers() {
        for (values, expected) in VECTORS {
            assert_eq!(hex::encode(hash_tuple(values)), *expected, "{values:?}");
        }
    }

    #[test]
    fn value_boundaries_change_the_hash() {
        let ab_c = hash_tuple(&[b"ab", b"c"]);
        let a_bc = hash_tuple(&[b"a", b"bc"]);
        let abc = hash_tuple(&[b"abc"]);

        assert_ne!(ab_c, a_bc);
        assert_ne!(ab_c, abc);
        assert_ne!(a_bc, abc);
    }

    #[test]
    fn empty_values_change_the_hash() {
        assert_ne!(hash_tuple(&[]), hash_tuple(&[b""]));
        assert_ne!(hash_tuple(&[b""]), hash_tuple(&[b"", b""]));
    }
}
