//! KMAC256 per [NIST SP 800-185](https://doi.org/10.6028/NIST.SP.800-185).

use cshake::{
    CShake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::Zeroizing;

/// cSHAKE256 rate in bytes: `w` in `bytepad(encode_string(K), 136)` (SP 800-185 §4.3).
const RATE: usize = 136;

/// cSHAKE function name `N` (SP 800-185 §4.3): `N = "KMAC"`.
const FUNCTION_NAME: &[u8] = b"KMAC";

/// Longest `left_encode(x)` / `right_encode(x)` of a `u64`: `n` bytes of `x` plus `enc8(n)`.
const MAX_ENCODE_LEN: usize = size_of::<u64>() + 1;

const BITS_PER_BYTE: u64 = 8;

/// Bit length of a byte string. SP 800-185 measures `len(S)` and `L` in bits.
fn bit_len(bytes: usize) -> u64 {
    BITS_PER_BYTE * bytes as u64
}

/// SP 800-185 §2.3.1, steps 1–3 of `left_encode(x)` / `right_encode(x)`:
///
/// > 1. Let n be the smallest positive integer for which 2^(8n) > x.
/// > 2. Let x_1, x_2, …, x_n be the base-256 encoding of x satisfying:
/// > x = Σ 2^(8(n-i)) x_i, for i = 1 to n.
/// > 3. Let O_i = enc8(x_i), for i = 1 to n.
///
/// Encodes `x` as big-endian bytes without leading zero bytes.
/// `x = 0` yields one zero byte.
fn base256(x: u64) -> Vec<u8> {
    if x == 0 {
        return vec![0];
    }

    // Drop the leading zero bytes. E.g. 256 = 00 … 00 01 00 → 01 00.
    let leading_zero_bytes = x.leading_zeros() as usize / 8;
    x.to_be_bytes()[leading_zero_bytes..].to_vec()
}

/// SP 800-185 §2.3.1 `left_encode(x)`:
///
/// > 4. Let O_0 = enc8(n).
/// > 5. Return O = O_0 || O_1 || … || O_(n−1) || O_n.
///
/// Prefixes the big-endian bytes of `x` with their count.
fn left_encode(x: u64) -> Vec<u8> {
    let o = base256(x);

    let mut out = Vec::with_capacity(MAX_ENCODE_LEN);
    out.push(o.len() as u8);
    out.extend_from_slice(&o);
    out
}

/// SP 800-185 §2.3.1 `right_encode(x)`:
///
/// > 4. Let O_(n+1) = enc8(n).
/// > 5. Return O = O_1 || O_2 || … || O_n || O_(n+1).
///
/// Suffixes the big-endian bytes of `x` with their count.
fn right_encode(x: u64) -> Vec<u8> {
    let mut out = base256(x);
    out.push(out.len() as u8);
    out
}

/// SP 800-185 §2.3.2 `encode_string(S)`:
///
/// > 1. Return left_encode(len(S)) || S.
///
/// Prefixes `S` with its length in bits.
fn encode_string(s: &[u8]) -> Zeroizing<Vec<u8>> {
    // Reserve upfront so the key is never left behind in a freed reallocation.
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_ENCODE_LEN + s.len()));
    out.extend_from_slice(&left_encode(bit_len(s.len())));
    out.extend_from_slice(s);
    out
}

/// SP 800-185 §2.3.3 `bytepad(X, w)`:
///
/// > 1. z = left_encode(w) || X.
/// > 2. while len(z) mod 8 ≠ 0: z = z || 0
/// > 3. while (len(z)/8) mod w ≠ 0: z = z || 00000000
/// > 4. return z.
///
/// Prefixes `X` with `w` and zero-pads the result to a multiple of `w` bytes.
/// `X` is a byte string, so step 2 appends nothing.
fn bytepad(x: &[u8], w: usize) -> Zeroizing<Vec<u8>> {
    // Reserve upfront so the key is never left behind in a freed reallocation.
    let capacity = (MAX_ENCODE_LEN + x.len()).next_multiple_of(w);
    let mut z = Zeroizing::new(Vec::with_capacity(capacity));

    // 1. z = left_encode(w) || X
    z.extend_from_slice(&left_encode(w as u64));
    z.extend_from_slice(x);

    // 3. while (len(z)/8) mod w ≠ 0: z = z || 00000000
    let padded_len = z.len().next_multiple_of(w);
    z.resize(padded_len, 0);
    z
}

/// SP 800-185 §4.3 `KMAC256(K, X, L, S)`:
///
/// > 1. newX = bytepad(encode_string(K), 136) || X || right_encode(L).
/// > 2. return cSHAKE256(newX, L, "KMAC", S).
///
/// Hashes the padded key, `X` and the output length with cSHAKE256 under
/// function name "KMAC" and customization `S`, filling `out`.
/// `L` is `8 * out.len()` bits. `newX` is fed to cSHAKE256 piecewise.
pub(crate) fn kmac256(key: &[u8], data: &[u8], customization: &[u8], out: &mut [u8]) {
    let mut hasher = CShake256::new_with_function_name(FUNCTION_NAME, customization);

    // 1. newX = bytepad(encode_string(K), 136) || X || right_encode(L)
    hasher.update(&bytepad(&encode_string(key), RATE));
    hasher.update(data);
    hasher.update(&right_encode(bit_len(out.len())));

    // 2. return cSHAKE256(newX, L, "KMAC", S)
    hasher.finalize_xof().read(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_zero() {
        assert_eq!(left_encode(0), [1, 0]);
        assert_eq!(right_encode(0), [0, 1]);
        assert_eq!(*encode_string(b""), [1, 0]);
    }

    #[test]
    fn encodes_multi_byte() {
        assert_eq!(left_encode(256), [2, 1, 0]);
        assert_eq!(right_encode(256), [1, 0, 2]);
        assert_eq!(*encode_string(b"\xab"), [1, 8, 0xab]);
    }

    #[test]
    fn bytepad_fills_to_multiple_of_w() {
        assert_eq!(*bytepad(b"\xab", 4), [1, 4, 0xab, 0]);
        assert_eq!(*bytepad(b"\xab\xcd", 4), [1, 4, 0xab, 0xcd]);
        assert_eq!(bytepad(&[0; 3], 4).len(), 8);
    }
}
