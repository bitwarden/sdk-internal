//! KMAC256 ([NIST SP 800-185 §4](https://doi.org/10.6028/NIST.SP.800-185)).

use crate::{Error, backend};

/// Shortest output in bytes. SP 800-185 §8.4.2: `L` is at least 32 bits.
pub const MIN_OUT_LEN: usize = 4;

/// Computes KMAC256 of `data` under `key` with customization string `customization`, filling
/// `out`. The output length `L` is `out.len()` bytes. Fails if `out` is shorter than 4 bytes.
pub fn kmac256(key: &[u8], data: &[u8], customization: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if out.len() < MIN_OUT_LEN {
        return Err(Error::InvalidParameters);
    }

    backend::kmac256::kmac256(key, data, customization, out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::bytes;

    // NIST SP 800-185 KMAC samples 4–6.
    const KEY: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    const TAGGED: &[u8] = b"My Tagged Application";

    fn kmac_512(data: &[u8], customization: &[u8]) -> String {
        let mut out = [0u8; 64];
        kmac256(&bytes(KEY), data, customization, &mut out).expect("valid output length");
        hex::encode(out)
    }

    fn data_200() -> Vec<u8> {
        (0..200).map(|i| i as u8).collect()
    }

    #[test]
    fn sample_4() {
        assert_eq!(
            kmac_512(&[0, 1, 2, 3], TAGGED),
            concat!(
                "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7",
                "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
            )
        );
    }

    #[test]
    fn sample_5() {
        assert_eq!(
            kmac_512(&data_200(), b""),
            concat!(
                "75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691",
                "589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69"
            )
        );
    }

    #[test]
    fn sample_6() {
        assert_eq!(
            kmac_512(&data_200(), TAGGED),
            concat!(
                "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d9",
                "70fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965"
            )
        );
    }

    /// Byte `i` of an `n`-byte input is `i mod 256`.
    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| i as u8).collect()
    }

    /// `(key, data, customization)` lengths in bytes on SP 800-185 block boundaries and the 32-byte
    /// tag from OpenSSL 4.1 `openssl mac KMAC256`. OpenSSL rejects keys outside 4..=512 bytes and
    /// customizations over 512 bytes; those tags come from OpenSSL's `KECCAK-KMAC-256` digest over
    /// the §4.3 `newX` prefixed with the cSHAKE header.
    const BOUNDARIES: &[(usize, usize, usize, &str)] = &[
        // Empty key.
        (
            0,
            4,
            0,
            "0072550c3ed804352724ce60ca60d2e36cdab097ae60ba93f515d16e76c9552c",
        ),
        // bytepad(encode_string(K), 136) fills one block, then spills into a second.
        (
            131,
            4,
            0,
            "80996cdcf476bf4e8bac465d7dc08c8978dc1951f99a09489acf61b9d6943c8e",
        ),
        (
            132,
            4,
            0,
            "90f9681201d94dafd5f74b58d7e68210bac07f60e7895641786b56239dab99f8",
        ),
        (
            267,
            4,
            0,
            "b69c6a4d55079103cd104a821088015919a736188a4c9b6d9de815bf0e869774",
        ),
        (
            268,
            4,
            0,
            "f62c7e9140f0082ededc95aaa948d8626e04e57e6fb24cc06dd05d4e0d6f45a3",
        ),
        // The cSHAKE header fills one block, then spills into a second.
        (
            32,
            4,
            125,
            "9005a51cdd6e7e420bd3dab10dbd20e14ae5ae8dc22e7e2242157afed531fa59",
        ),
        (
            32,
            4,
            126,
            "b45608f4a78ed75703a00d59a1aa539fc710a1a908a64d00a266d81238da3b85",
        ),
        (
            32,
            4,
            261,
            "2a6324de269c46496f6a70684a880bea018c23e57110c379d97d0c21c3396aad",
        ),
        (
            32,
            4,
            262,
            "16f9cbf38a776c125ec4854a4afea1bdfa79287e00731b2b78bd39f2ab2081c1",
        ),
        // left_encode(len(S)) grows to 3 bytes of length.
        (
            32,
            4,
            8193,
            "dc8ece0786a1f6d977a63a01c28a0f197c6ac591ff10469539a08788a7bb9455",
        ),
        // X || right_encode(L) ends just before, on, and past a block edge.
        (
            32,
            133,
            0,
            "f06b0f6940edff2ead0bd0cf86a02745e73123e47e2cbf28af5913f5665fc524",
        ),
        (
            32,
            134,
            0,
            "5a8f643fe4a4a4e5518cc8f56af50edeb869269bcb20e33e3cf05bee8d5f39dd",
        ),
        (
            32,
            136,
            0,
            "6cfa0d684f84365a9cadca8bada217ed1326875065e93e3e2d081f0221e264fe",
        ),
    ];

    #[test]
    fn block_boundaries() {
        for &(key_len, data_len, customization_len, tag) in BOUNDARIES {
            let mut out = [0u8; 32];
            kmac256(
                &pattern(key_len),
                &pattern(data_len),
                &pattern(customization_len),
                &mut out,
            )
            .expect("valid output length");

            assert_eq!(
                hex::encode(out),
                tag,
                "key {key_len}, data {data_len}, customization {customization_len}"
            );
        }
    }

    /// Output spans two squeeze blocks. Tag from OpenSSL 4.1 `openssl mac KMAC256`.
    #[test]
    fn output_past_one_block() {
        let mut out = [0u8; 137];
        kmac256(&pattern(32), &pattern(4), b"", &mut out).expect("valid output length");

        assert_eq!(
            hex::encode(out),
            concat!(
                "1ffdc039a9996d288c62c1c7b67fae26612f092fd91965af85e1c8f8b6adc260",
                "472db9f8b8d491fafa6a390719068865142964b658220be237705f1c8765ead3",
                "8fc1c45cf3afd299d2c4f1c3b7d284b1ebe8e86c5e520d27d921660e566df404",
                "cccdcf8a401fc2454828c4231854bdfd9dc445e278a8a65eba0014196ef590d5",
                "1c0932595a6151f237"
            )
        );
    }

    /// SP 800-185 §8.4.2: `L` is at least 32 bits. Tag from OpenSSL 4.1 `openssl mac KMAC256`.
    #[test]
    fn rejects_output_below_32_bits() {
        let mut short = [0u8; MIN_OUT_LEN - 1];
        assert_eq!(
            kmac256(&pattern(32), &pattern(4), b"", &mut short),
            Err(Error::InvalidParameters)
        );

        let mut shortest = [0u8; MIN_OUT_LEN];
        kmac256(&pattern(32), &pattern(4), b"", &mut shortest).expect("4-byte output is valid");
        assert_eq!(hex::encode(shortest), "03a64d76");
    }

    #[test]
    fn output_length_is_bound() {
        let mut short = [0u8; 32];
        kmac256(&bytes(KEY), b"data", b"", &mut short).expect("valid output length");
        let mut long = [0u8; 64];
        kmac256(&bytes(KEY), b"data", b"", &mut long).expect("valid output length");
        assert_ne!(short, long[..32]);
    }
}
