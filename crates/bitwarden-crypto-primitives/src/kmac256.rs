//! KMAC256 ([NIST SP 800-185 §4](https://doi.org/10.6028/NIST.SP.800-185)).

use crate::backend;

/// Computes KMAC256 of `data` under `key` with customization string `customization`, filling
/// `out`. The output length `L` is `out.len()` bytes.
pub fn kmac256(key: &[u8], data: &[u8], customization: &[u8], out: &mut [u8]) {
    backend::kmac256::kmac256(key, data, customization, out)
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
        kmac256(&bytes(KEY), data, customization, &mut out);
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

    #[test]
    fn output_length_is_bound() {
        let mut short = [0u8; 32];
        kmac256(&bytes(KEY), b"data", b"", &mut short);
        let mut long = [0u8; 64];
        kmac256(&bytes(KEY), b"data", b"", &mut long);
        assert_ne!(short, long[..32]);
    }
}
