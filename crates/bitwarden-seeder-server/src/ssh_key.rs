use bitwarden_crypto_primitives::rsa;
use bitwarden_ssh::{
    generator::{KeyAlgorithm, generate_sshkey},
    import::import_pkcs8_der_key,
};
use bitwarden_vault::SshKeyView;
use thiserror::Error;

use crate::SeederClient;

/// Generates the keys of SSH key items.
#[derive(uniffi::Object)]
pub struct SshKeyClient;

/// The type of an SSH key.
#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum SshKeyAlgorithm {
    /// Ed25519.
    Ed25519,
    /// RSA with a 2048-bit modulus. Clients do not generate this type, but users can import it.
    Rsa2048,
    /// RSA with a 3072-bit modulus.
    Rsa3072,
    /// RSA with a 4096-bit modulus.
    Rsa4096,
    /// ECDSA on the NIST curve P-256.
    EcdsaP256,
    /// ECDSA on the NIST curve P-384.
    EcdsaP384,
    /// ECDSA on the NIST curve P-521.
    EcdsaP521,
    /// The post-quantum composite of ML-DSA-44 and Ed25519.
    MlDsa44Ed25519,
    /// The post-quantum composite of ML-DSA-87 and ECDSA P-384.
    MlDsa87P384,
}

/// Errors that can occur when generating an SSH key.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum SshKeyError {
    /// The SDK could not generate the key.
    #[error("The SSH key could not be generated")]
    KeyGenerationFailed,
    /// The SDK could not import the new RSA-2048 key.
    #[error("The SSH key could not be imported")]
    KeyImportFailed,
}

#[uniffi::export]
impl SeederClient {
    /// SSH key operations. No keys have to be loaded.
    pub fn ssh_key(&self) -> SshKeyClient {
        SshKeyClient
    }
}

#[uniffi::export]
impl SshKeyClient {
    /// Generates an SSH key. The private key is in the OpenSSH format.
    pub fn generate_ssh_key(&self, algorithm: SshKeyAlgorithm) -> Result<SshKeyView, SshKeyError> {
        let algorithm = match algorithm {
            SshKeyAlgorithm::Rsa2048 => return import_new_rsa_2048_key(),
            SshKeyAlgorithm::Ed25519 => KeyAlgorithm::Ed25519,
            SshKeyAlgorithm::Rsa3072 => KeyAlgorithm::Rsa3072,
            SshKeyAlgorithm::Rsa4096 => KeyAlgorithm::Rsa4096,
            SshKeyAlgorithm::EcdsaP256 => KeyAlgorithm::EcdsaP256,
            SshKeyAlgorithm::EcdsaP384 => KeyAlgorithm::EcdsaP384,
            SshKeyAlgorithm::EcdsaP521 => KeyAlgorithm::EcdsaP521,
            SshKeyAlgorithm::MlDsa44Ed25519 => KeyAlgorithm::MlDsa44Ed25519,
            SshKeyAlgorithm::MlDsa87P384 => KeyAlgorithm::MlDsa87P384,
        };

        generate_sshkey(algorithm)
            .map(SshKeyView::from)
            .map_err(|_| SshKeyError::KeyGenerationFailed)
    }
}

/// Makes an RSA-2048 key as an external tool would, and imports it with the import code of the
/// clients.
fn import_new_rsa_2048_key() -> Result<SshKeyView, SshKeyError> {
    let key = rsa::PrivateKey::generate(rsa::KeySize::Rsa2048)
        .to_pkcs8_der()
        .map_err(|_| SshKeyError::KeyGenerationFailed)?;

    import_pkcs8_der_key(&key)
        .map(SshKeyView::from)
        .map_err(|_| SshKeyError::KeyImportFailed)
}

#[cfg(test)]
mod tests {
    use bitwarden_encoding::B64;
    use bitwarden_ssh::import::import_key;

    use super::*;

    #[test]
    fn generated_key_has_the_requested_type_and_can_be_imported() {
        let client = SeederClient::new().ssh_key();

        for (algorithm, key_type) in [
            (SshKeyAlgorithm::Ed25519, "ssh-ed25519"),
            (SshKeyAlgorithm::Rsa2048, "ssh-rsa"),
            (SshKeyAlgorithm::Rsa3072, "ssh-rsa"),
            (SshKeyAlgorithm::Rsa4096, "ssh-rsa"),
            (SshKeyAlgorithm::EcdsaP256, "ecdsa-sha2-nistp256"),
            (SshKeyAlgorithm::EcdsaP384, "ecdsa-sha2-nistp384"),
            (SshKeyAlgorithm::EcdsaP521, "ecdsa-sha2-nistp521"),
            (SshKeyAlgorithm::MlDsa44Ed25519, "ssh-mldsa44-ed25519"),
            (SshKeyAlgorithm::MlDsa87P384, "ssh-mldsa87-p384"),
        ] {
            let key = client.generate_ssh_key(algorithm).unwrap();
            assert_eq!(key.public_key.split(' ').next(), Some(key_type));

            let imported_key = import_key(key.private_key.clone(), None).unwrap();
            assert_eq!(SshKeyView::from(imported_key), key);
        }
    }

    #[test]
    fn generated_rsa_key_has_the_requested_size() {
        // The key type, the exponent 65537, the length prefixes and the sign byte of the modulus.
        const BYTES_WITHOUT_MODULUS: usize = 23;
        let client = SeederClient::new().ssh_key();

        for (algorithm, bits) in [
            (SshKeyAlgorithm::Rsa2048, 2048),
            (SshKeyAlgorithm::Rsa3072, 3072),
            (SshKeyAlgorithm::Rsa4096, 4096),
        ] {
            let key = client.generate_ssh_key(algorithm).unwrap();
            let public_key: B64 = key.public_key.split(' ').nth(1).unwrap().parse().unwrap();

            assert_eq!(
                public_key.as_bytes().len(),
                BYTES_WITHOUT_MODULUS + bits / 8
            );
        }
    }
}
