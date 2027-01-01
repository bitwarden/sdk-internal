//! Make the keys of a new organization, and the key pair of an organization that has none.
//!
//! With the `post-quantum-e2e-crypto-m1` flag, organizations get an XAES-256-GCM organization key
//! and a composite ML-KEM key pair. Without it, an AES-256-CBC-HMAC organization key and an
//! RSA-2048 key pair.

use bitwarden_core::{
    OrganizationId,
    key_management::{KeySlotIds, PrivateKeySlotId, SymmetricKeySlotId},
};
use bitwarden_crypto::{
    CryptoError, EncString, KeyStoreContext, PublicKey, PublicKeyEncryptionAlgorithm,
    SymmetricKeyAlgorithm, UnsignedSharedKey, UnsignedSharedKeyNamespace,
};
use bitwarden_error::bitwarden_error;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::OrganizationCryptoManagementClient;

/// Errors returned when making organization keys.
#[derive(Debug, Error)]
#[bitwarden_error(flat)]
pub enum MakeOrganizationKeysError {
    /// The client is locked, so the user's or the organization's keys are not available.
    #[error("The client must be unlocked to make organization keys")]
    NotUnlocked,
    /// The client does not hold the organization's key.
    #[error("The client does not hold the organization's key")]
    NoKey,
    /// A key could not be made, wrapped or encapsulated.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// The keys of a new organization.
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record]
pub struct MakeOrganizationKeysResponse {
    /// The new organization key, encapsulated to the user's public key.
    pub organization_key: UnsignedSharedKey,
    /// The organization's key pair.
    pub key_pair: OrganizationKeyPair,
}

/// The public-key encryption key pair of an organization.
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
#[bitwarden_ffi::wasm_record]
pub struct OrganizationKeyPair {
    /// The public key: SPKI DER for RSA, COSE_Key for composite ML-KEM.
    pub public_key: PublicKey,
    /// The private key, wrapped by the organization key.
    pub wrapped_private_key: EncString,
}

/// Algorithms of an organization's keys.
pub struct OrganizationKeyAlgorithms {
    /// The algorithm of the organization key.
    pub organization_key: SymmetricKeyAlgorithm,
    /// The algorithm of the organization's key pair.
    pub key_pair: PublicKeyEncryptionAlgorithm,
}

#[bitwarden_ffi::wasm_export]
impl OrganizationCryptoManagementClient {
    /// Makes the keys of a new organization: an organization key, encapsulated to the user's
    /// public key, and a key pair whose private key is wrapped by the organization key.
    ///
    /// Returns [`MakeOrganizationKeysError::NotUnlocked`] when the client is locked.
    pub async fn make_org_keys(
        &self,
    ) -> Result<MakeOrganizationKeysResponse, MakeOrganizationKeysError> {
        let algorithms = self.organization_key_algorithms().await;
        let mut ctx = self.key_store.context();

        let user_public_key = ctx
            .get_public_key(PrivateKeySlotId::UserPrivateKey)
            .map_err(|_| MakeOrganizationKeysError::NotUnlocked)?;

        let (_, keys) = make_new_organization_keys(&user_public_key, algorithms, &mut ctx)?;
        Ok(keys)
    }

    /// Makes a key pair for an existing organization that has none. The private key is wrapped
    /// by the organization's key.
    ///
    /// Returns [`MakeOrganizationKeysError::NoKey`] when the client does not hold the
    /// organization's key.
    pub async fn make_org_keys_for_backfill(
        &self,
        organization_id: OrganizationId,
    ) -> Result<OrganizationKeyPair, MakeOrganizationKeysError> {
        let algorithms = self.organization_key_algorithms().await;
        let mut ctx = self.key_store.context();

        let organization_root_symmetric_key = SymmetricKeySlotId::Organization(organization_id);
        if !ctx.has_symmetric_key(organization_root_symmetric_key) {
            return Err(MakeOrganizationKeysError::NoKey);
        }

        make_public_key_encryption_key_pair(
            organization_root_symmetric_key,
            algorithms.key_pair,
            &mut ctx,
        )
    }
}

impl OrganizationCryptoManagementClient {
    async fn organization_key_algorithms(&self) -> OrganizationKeyAlgorithms {
        let flags = self
            .flags
            .try_get()
            .await
            .ok()
            .flatten()
            .unwrap_or_default();

        if flags.post_quantum_e2e_crypto_m1 {
            OrganizationKeyAlgorithms {
                organization_key: SymmetricKeyAlgorithm::XAes256Gcm,
                key_pair: PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384,
            }
        } else {
            OrganizationKeyAlgorithms {
                organization_key: SymmetricKeyAlgorithm::Aes256CbcHmac,
                key_pair: PublicKeyEncryptionAlgorithm::RsaOaepSha1,
            }
        }
    }
}

/// Makes the keys of a new organization, and encapsulates the organization key to
/// `owner_public_key`. Also returns the slot of the organization key in `ctx`.
///
/// This function does not verify `owner_public_key`. Whoever holds its private key can read the
/// organization key, so the caller must trust the public key.
pub fn make_new_organization_keys(
    owner_public_key: &PublicKey,
    algorithms: OrganizationKeyAlgorithms,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<(SymmetricKeySlotId, MakeOrganizationKeysResponse), MakeOrganizationKeysError> {
    let organization_root_symmetric_key = ctx.make_symmetric_key(algorithms.organization_key);
    let public_key_encryption_key_pair = make_public_key_encryption_key_pair(
        organization_root_symmetric_key,
        algorithms.key_pair,
        ctx,
    )?;

    let keys = MakeOrganizationKeysResponse {
        organization_key: UnsignedSharedKey::encapsulate(
            organization_root_symmetric_key,
            owner_public_key,
            UnsignedSharedKeyNamespace::OrganizationKey,
            ctx,
        )?,
        key_pair: public_key_encryption_key_pair,
    };
    Ok((organization_root_symmetric_key, keys))
}

/// Makes a key pair of `algorithm` and wraps its private key with
/// `organization_root_symmetric_key`.
fn make_public_key_encryption_key_pair(
    organization_root_symmetric_key: SymmetricKeySlotId,
    algorithm: PublicKeyEncryptionAlgorithm,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<OrganizationKeyPair, MakeOrganizationKeysError> {
    let private_key = ctx.make_private_key(algorithm);

    Ok(OrganizationKeyPair {
        public_key: ctx.get_public_key(private_key)?,
        wrapped_private_key: ctx.wrap_private_key(organization_root_symmetric_key, private_key)?,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitwarden_api_api::apis::ApiClient;
    use bitwarden_core::client::{ApiConfigurations, persisted_state::FLAGS};
    use bitwarden_crypto::{KeyStore, PrivateKey, SymmetricCryptoKey};
    use bitwarden_state::registry::StateRegistry;

    use super::*;

    /// Whether the `post-quantum-e2e-crypto-m1` flag is on.
    #[derive(Clone, Copy)]
    enum PostQuantum {
        On,
        Off,
    }

    /// An unlocked client with an RSA user key pair and the key of `organization_id`.
    async fn client(
        post_quantum: PostQuantum,
        organization_id: OrganizationId,
    ) -> OrganizationCryptoManagementClient {
        let key_store = KeyStore::default();
        {
            let mut ctx = key_store.context_mut();
            #[allow(deprecated)]
            ctx.set_private_key(
                PrivateKeySlotId::UserPrivateKey,
                PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1),
            )
            .expect("the context is mutable");
            #[allow(deprecated)]
            ctx.set_symmetric_key(
                SymmetricKeySlotId::Organization(organization_id),
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            )
            .expect("the context is mutable");
        }

        let flags = StateRegistry::new_with_memory_db().value::<FLAGS>();
        let mut value = flags.try_get().await.ok().flatten().unwrap_or_default();
        value.post_quantum_e2e_crypto_m1 = matches!(post_quantum, PostQuantum::On);
        flags.set(value).await.expect("the state is in memory");

        OrganizationCryptoManagementClient {
            key_store,
            api_configurations: Arc::new(ApiConfigurations::from_api_client(
                ApiClient::new_mocked(|_| {}),
            )),
            repository: None,
            flags,
        }
    }

    /// Decapsulates the organization key, then unwraps the private key with it, asserting the
    /// algorithms of both.
    fn assert_keys(
        client: &OrganizationCryptoManagementClient,
        keys: &MakeOrganizationKeysResponse,
        organization_key_algorithm: SymmetricKeyAlgorithm,
    ) {
        let mut ctx = client.key_store.context();
        let organization_key = keys
            .organization_key
            .decapsulate(
                PrivateKeySlotId::UserPrivateKey,
                UnsignedSharedKeyNamespace::OrganizationKey,
                &mut ctx,
            )
            .expect("the organization key is encapsulated to the user");
        #[allow(deprecated)]
        let key = ctx
            .dangerous_get_symmetric_key(organization_key)
            .expect("the organization key was added");
        let actual = match key {
            SymmetricCryptoKey::XAes256GcmKey(_) => SymmetricKeyAlgorithm::XAes256Gcm,
            SymmetricCryptoKey::Aes256CbcHmacKey(_) => SymmetricKeyAlgorithm::Aes256CbcHmac,
            _ => panic!("unexpected organization key type"),
        };
        assert_eq!(actual, organization_key_algorithm);

        assert_key_pair(&mut ctx, organization_key, &keys.key_pair);
    }

    /// Unwraps the private key with `organization_key` and checks it matches the public key.
    fn assert_key_pair(
        ctx: &mut KeyStoreContext<KeySlotIds>,
        organization_key: SymmetricKeySlotId,
        key_pair: &OrganizationKeyPair,
    ) {
        let private_key = ctx
            .unwrap_private_key(organization_key, &key_pair.wrapped_private_key)
            .expect("the private key is wrapped by the organization key");
        assert_eq!(
            ctx.get_public_key(private_key).expect("the key was added"),
            key_pair.public_key
        );
    }

    #[tokio::test]
    async fn test_make_org_keys_post_quantum() {
        let client = client(PostQuantum::On, OrganizationId::new_v4()).await;

        let keys = client.make_org_keys().await.unwrap();

        assert_eq!(
            keys.key_pair.public_key.algorithm(),
            PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384
        );
        assert_keys(&client, &keys, SymmetricKeyAlgorithm::XAes256Gcm);
    }

    #[tokio::test]
    async fn test_make_org_keys_classic() {
        let client = client(PostQuantum::Off, OrganizationId::new_v4()).await;

        let keys = client.make_org_keys().await.unwrap();

        assert!(keys.key_pair.public_key.to_der().is_ok());
        assert_keys(&client, &keys, SymmetricKeyAlgorithm::Aes256CbcHmac);
    }

    #[tokio::test]
    async fn test_make_org_keys_locked() {
        let client = OrganizationCryptoManagementClient {
            key_store: KeyStore::default(),
            ..client(PostQuantum::On, OrganizationId::new_v4()).await
        };

        assert!(matches!(
            client.make_org_keys().await,
            Err(MakeOrganizationKeysError::NotUnlocked)
        ));
    }

    #[tokio::test]
    async fn test_make_org_keys_for_backfill() {
        for (post_quantum, algorithm) in [
            (
                PostQuantum::On,
                PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384,
            ),
            (PostQuantum::Off, PublicKeyEncryptionAlgorithm::RsaOaepSha1),
        ] {
            let organization_id = OrganizationId::new_v4();
            let client = client(post_quantum, organization_id).await;

            let key_pair = client
                .make_org_keys_for_backfill(organization_id)
                .await
                .unwrap();

            assert_eq!(key_pair.public_key.algorithm(), algorithm);
            assert_key_pair(
                &mut client.key_store.context(),
                SymmetricKeySlotId::Organization(organization_id),
                &key_pair,
            );
        }
    }

    #[tokio::test]
    async fn test_make_org_keys_for_backfill_without_organization_key() {
        let client = client(PostQuantum::On, OrganizationId::new_v4()).await;

        assert!(matches!(
            client
                .make_org_keys_for_backfill(OrganizationId::new_v4())
                .await,
            Err(MakeOrganizationKeysError::NoKey)
        ));
    }
}
