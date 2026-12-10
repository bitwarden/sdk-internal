//! Wycheproof vectors for Diffie-Hellman key agreement.

use bitwarden_crypto_primitives::{p384, p521};
use serde::Deserialize;

use crate::{CaseInfo, Hex, Runner, load};

/// Left-pads a big-endian scalar to the curve's width, rejecting anything longer.
fn scalar<const LEN: usize>(bytes: &[u8]) -> Option<[u8; LEN]> {
    let trimmed = bytes.strip_prefix(&[0]).unwrap_or(bytes);
    if trimmed.len() > LEN {
        return None;
    }

    let mut padded = [0u8; LEN];
    padded[LEN - trimmed.len()..].copy_from_slice(trimmed);

    Some(padded)
}

/// `ecdh_ecpoint_test_schema_v1.json`: public keys as raw SEC1 points rather than DER.
#[derive(Deserialize)]
struct EcdhGroup {
    tests: Vec<EcdhCase>,
}

#[derive(Deserialize)]
struct EcdhCase {
    #[serde(flatten)]
    case: CaseInfo,
    public: Hex,
    private: Hex,
    shared: Hex,
}

/// Declares an ECDH runner over one curve module.
macro_rules! ecdh_test {
    ($name:ident, $module:ident, $file:expr) => {
        #[test]
        fn $name() {
            const NAME: &str = $file;

            let file = load::<EcdhGroup>(NAME);
            let mut runner = Runner::new(NAME);

            for group in &file.groups {
                for case in &group.tests {
                    let shared = scalar::<{ $module::SCALAR_LEN }>(&case.private)
                        .ok_or(())
                        .and_then(|bytes| $module::SecretKey::from_bytes(&bytes).map_err(|_| ()))
                        .and_then(|secret| {
                            let peer = $module::PublicKey::from_sec1_bytes(&case.public)
                                .map_err(|_| ())?;

                            Ok(secret.diffie_hellman(&peer).to_vec())
                        });

                    runner.check(&case.case, shared, &case.shared.to_vec());
                }
            }

            runner.finish(&file, 1);
        }
    };
}

ecdh_test!(ecdh_p384, p384, "ecdh_secp384r1_ecpoint");
ecdh_test!(ecdh_p521, p521, "ecdh_secp521r1_ecpoint");
