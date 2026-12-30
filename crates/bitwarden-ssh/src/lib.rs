#![doc = include_str!("../README.md")]

#[allow(missing_docs)]
pub mod error;
mod export;
pub use export::export_pkcs8_der_key;
#[allow(missing_docs)]
pub mod generator;
#[allow(missing_docs)]
pub mod import;

use error::SshKeyExportError;
use ssh_key::{HashAlg, LineEnding, PrivateKey};

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

/// Decoded SSH key material returned by this crate's import/generate functions.
#[derive(Debug)]
pub struct SshKeyData {
    /// SSH private key in unencrypted OpenSSH format.
    pub private_key: String,
    /// SSH public key according to RFC 4253.
    pub public_key: String,
    /// SSH fingerprint using SHA256 in the format: `SHA256:BASE64_ENCODED_FINGERPRINT`.
    pub fingerprint: String,
}

fn ssh_private_key_to_data(value: PrivateKey) -> Result<SshKeyData, SshKeyExportError> {
    let private_key_openssh = value
        .to_openssh(LineEnding::LF)
        .map_err(|_| SshKeyExportError::KeyConversion)?;

    Ok(SshKeyData {
        private_key: private_key_openssh.to_string(),
        public_key: value.public_key().to_string(),
        fingerprint: value.fingerprint(HashAlg::Sha256).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Block size of the `none` cipher, which the private section is padded to.
    const BLOCK_SIZE: usize = 8;

    /// ECDSA keys written by OpenSSH, by private scalar encoding:
    /// - sign byte: P-256 scalar with the high bit set (33 bytes)
    /// - full width: P-384 (48 bytes), P-521 (66 bytes)
    /// - short: leading zero byte stripped (P-256 31, P-384 47, P-521 65 bytes)
    const OPENSSH_ECDSA_KEYS: [&str; 7] = [
        include_str!("../resources/import/ecdsa_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p384_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p521_full_scalar_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p256_short_scalar_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p384_short_scalar_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p521_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p521_short_scalar_openssh_unencrypted"),
    ];

    fn decode(pem: &str) -> PrivateKey {
        PrivateKey::from_openssh(pem).unwrap()
    }

    fn encode(key: &PrivateKey) -> String {
        ssh_private_key_to_data(key.clone()).unwrap().private_key
    }

    /// OpenSSH writes ECDSA scalars as minimal `mpint`s. Re-encoding must keep the key's bytes.
    #[test]
    fn encodes_like_openssh() {
        for pem in OPENSSH_ECDSA_KEYS {
            assert_eq!(encode(&decode(pem)), pem.replace("\r\n", "\n"));
        }
    }

    /// Comments of 0 to `BLOCK_SIZE` bytes hit every padding length. `ssh-key` rejects a
    /// misaligned private section or wrong padding bytes on decode.
    #[test]
    fn pads_every_length() {
        for pem in OPENSSH_ECDSA_KEYS {
            let mut key = decode(pem);

            for len in 0..=BLOCK_SIZE {
                key.set_comment("c".repeat(len));

                let decoded = decode(&encode(&key));
                assert_eq!(decoded, key);
                assert_eq!(decoded.comment(), key.comment());
            }
        }
    }

    #[test]
    fn keeps_non_ecdsa_keys() {
        let pems = [
            include_str!("../resources/import/ed25519_openssh_unencrypted"),
            include_str!("../resources/import/rsa_openssh_unencrypted"),
            include_str!("../resources/generator/mldsa87_p384_key"),
        ];

        for pem in pems {
            assert_eq!(encode(&decode(pem)), pem.replace("\r\n", "\n"));
        }
    }

    #[test]
    fn keeps_encrypted_ecdsa_keys() {
        let pem = include_str!("../resources/import/ecdsa_p256_openssh_encrypted");
        let key = decode(pem);
        assert!(key.is_encrypted());
        assert_eq!(encode(&key), pem.replace("\r\n", "\n"));
    }
}
