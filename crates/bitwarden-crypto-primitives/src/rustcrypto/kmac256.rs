use cshake::{
    CShake256,
    digest::{ExtendableOutput, Update, XofReader},
};

/// cSHAKE256 rate in bytes.
const RATE: usize = 136;

/// SP 800-185 §2.3.1 `left_encode(x)` / `right_encode(x)`: minimal big-endian bytes of `x` with
/// their count prepended or appended.
fn minimal_be(x: u64) -> ([u8; 8], usize) {
    let be = x.to_be_bytes();
    let skip = be.iter().take_while(|&&b| b == 0).count().min(7);
    (be, skip)
}

fn left_encode(x: u64, out: &mut Vec<u8>) {
    let (be, skip) = minimal_be(x);
    out.push((8 - skip) as u8);
    out.extend_from_slice(&be[skip..]);
}

fn right_encode(x: u64, out: &mut Vec<u8>) {
    let (be, skip) = minimal_be(x);
    out.extend_from_slice(&be[skip..]);
    out.push((8 - skip) as u8);
}

pub(crate) fn kmac256(key: &[u8], data: &[u8], customization: &[u8], out: &mut [u8]) {
    let mut hasher = CShake256::new_with_function_name(b"KMAC", customization);

    // bytepad(encode_string(K), 136)
    let mut padded_key = zeroize::Zeroizing::new(Vec::with_capacity(key.len() + 2 * 9));
    left_encode(RATE as u64, &mut padded_key);
    left_encode(8 * key.len() as u64, &mut padded_key);
    padded_key.extend_from_slice(key);
    let padded_len = padded_key.len().next_multiple_of(RATE);
    padded_key.resize(padded_len, 0);
    hasher.update(&padded_key);

    hasher.update(data);

    let mut length = Vec::with_capacity(9);
    right_encode(8 * out.len() as u64, &mut length);
    hasher.update(&length);

    hasher.finalize_xof().read(out);
}
