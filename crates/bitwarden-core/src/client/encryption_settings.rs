#[cfg(any(feature = "internal", feature = "secrets"))]
use bitwarden_crypto::KeyStore;
#[cfg(feature = "secrets")]
use bitwarden_crypto::SymmetricCryptoKey;
#[cfg(feature = "internal")]
use bitwarden_crypto::{KeyStoreContext, UnsignedSharedKey, UnsignedSharedKeyNamespace};
use bitwarden_error::bitwarden_error;
use thiserror::Error;
#[cfg(feature = "internal")]
use tracing::info;

#[cfg(any(feature = "secrets", feature = "internal"))]
use crate::OrganizationId;
#[cfg(any(feature = "internal", feature = "secrets"))]
use crate::key_management::{KeySlotIds, SymmetricKeySlotId};
use crate::{MissingPrivateKeyError, error::UserIdAlreadySetError};
#[cfg(feature = "internal")]
use crate::{ProviderId, key_management::PrivateKeySlotId};

#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum EncryptionSettingsError {
    #[error("Cryptography error, {0}")]
    Crypto(#[from] bitwarden_crypto::CryptoError),

    #[error("Cryptography Initialization error")]
    CryptoInitialization,

    #[error(transparent)]
    MissingPrivateKey(#[from] MissingPrivateKeyError),

    #[error(transparent)]
    UserIdAlreadySet(#[from] UserIdAlreadySetError),

    #[error("Wrong Pin")]
    WrongPin,

    /// No PIN envelope is available, e.g. an AfterFirstUnlock PIN after an app restart
    #[error("Pin unlock not available")]
    PinUnlockNotAvailable,

    /// The user-key could not be set to the state, and the sdk will remain locked
    #[error("Unable to set user-key to state")]
    UserKeyStateUpdateFailed,

    #[error("Unable to retrieve user-key from state")]
    UserKeyStateRetrievalFailed,

    #[error("Invalid upgrade token")]
    InvalidUpgradeToken,

    /// Retrieval of the key-connector-key from key-connector failed
    #[error("Key connector retrieval failed")]
    KeyConnectorRetrievalFailed,

    /// The local user data key could not be initialized.
    #[error("Unable to initialize local user data key")]
    LocalUserDataKeyInitFailed,

    /// The local user data key could not be loaded into the key store context.
    #[error("Unable to load local user data key into key store")]
    LocalUserDataKeyLoadFailed,

    /// The migration (re-wrap) of the local user data key failed after a user key upgrade
    #[error("Unable to migrate local user data key after user key upgrade")]
    LocalUserDataMigrationFailed,
}

#[allow(missing_docs)]
pub struct EncryptionSettings {}

impl EncryptionSettings {
    /// Initialize the encryption settings with only a single decrypted organization key.
    /// This is used only for logging in Secrets Manager with an access token
    #[cfg(feature = "secrets")]
    pub(crate) fn new_single_org_key(
        organization_id: OrganizationId,
        key: SymmetricCryptoKey,
        store: &KeyStore<KeySlotIds>,
    ) {
        // FIXME: [PM-18098] When this is part of crypto we won't need to use deprecated methods
        #[allow(deprecated)]
        store
            .context_mut()
            .set_symmetric_key(SymmetricKeySlotId::Organization(organization_id), key)
            .expect("Mutable context");
    }

    /// Set the organization and provider keys in a single [KeyStoreContext], so no other context
    /// observes a partially applied set.
    ///
    /// Provider keys are set first, since organization keys may later be wrapped by a provider
    /// key.
    ///
    /// - `provider_keys == None`: the provider slots are left untouched.
    /// - `provider_keys == Some(keys)`: all provider slots are replaced with `keys`, so an empty
    ///   list clears them.
    #[cfg(feature = "internal")]
    #[bitwarden_logging::instrument(err)]
    pub(crate) fn set_org_crypto(
        org_enc_keys: Vec<(OrganizationId, UnsignedSharedKey)>,
        provider_enc_keys: Option<Vec<(ProviderId, UnsignedSharedKey)>>,
        store: &KeyStore<KeySlotIds>,
    ) -> Result<(), EncryptionSettingsError> {
        let mut ctx = store.context_mut();

        if let Some(provider_enc_keys) = provider_enc_keys {
            Self::set_provider_keys(provider_enc_keys, &mut ctx)?;
        }
        Self::set_org_keys(org_enc_keys, &mut ctx)
    }

    /// Replace all provider slots with the given provider keys.
    ///
    /// A provider key that fails to decapsulate is skipped, so it cannot prevent the remaining
    /// provider keys, or the organization keys, from being set.
    #[cfg(feature = "internal")]
    fn set_provider_keys(
        provider_enc_keys: Vec<(ProviderId, UnsignedSharedKey)>,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> Result<(), EncryptionSettingsError> {
        // Make sure we only keep the keys given in the arguments and not any of the previous
        // ones, which might be from providers that the user is no longer a member of. This also
        // applies when no provider keys are given.
        ctx.retain_symmetric_keys(|key_ref| !matches!(key_ref, SymmetricKeySlotId::Provider(_)));

        if provider_enc_keys.is_empty() {
            return Ok(());
        }

        if !ctx.has_private_key(PrivateKeySlotId::UserPrivateKey) {
            info!("User private key is missing, cannot set provider keys");
            return Err(MissingPrivateKeyError.into());
        }

        info!("Decrypting provider keys");
        for (provider_id, provider_enc_key) in provider_enc_keys {
            let _span = tracing::span!(
                tracing::Level::INFO,
                "decapsulate_provider_key",
                provider_id = %provider_id
            )
            .entered();
            let result = provider_enc_key
                .decapsulate(
                    PrivateKeySlotId::UserPrivateKey,
                    UnsignedSharedKeyNamespace::ProviderKey,
                    ctx,
                )
                .and_then(|provider_symmetric_key| {
                    ctx.persist_symmetric_key(
                        provider_symmetric_key,
                        SymmetricKeySlotId::Provider(provider_id),
                    )
                });
            match result {
                Ok(()) => info!("Successfully decapsulated provider key"),
                Err(e) => tracing::warn!("Failed to decapsulate provider key, skipping: {e}"),
            }
        }

        Ok(())
    }

    #[cfg(feature = "internal")]
    fn set_org_keys(
        org_enc_keys: Vec<(OrganizationId, UnsignedSharedKey)>,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> Result<(), EncryptionSettingsError> {
        // FIXME: [PM-11690] - Early abort to handle private key being corrupt
        if org_enc_keys.is_empty() {
            info!("No organization keys to set");
            return Ok(());
        }

        if !ctx.has_private_key(PrivateKeySlotId::UserPrivateKey) {
            info!("User private key is missing, cannot set organization keys");
            return Err(MissingPrivateKeyError.into());
        }

        // Make sure we only keep the keys given in the arguments and not any of the previous
        // ones, which might be from organizations that the user is no longer a part of anymore
        ctx.retain_symmetric_keys(|key_ref| {
            !matches!(key_ref, SymmetricKeySlotId::Organization(_))
        });

        info!("Decrypting organization keys");
        // Decrypt the org keys with the private key
        for (org_id, org_enc_key) in org_enc_keys {
            let _span =
                tracing::span!(tracing::Level::INFO, "decapsulate_org_key", org_id = %org_id)
                    .entered();
            match org_enc_key.decapsulate(
                PrivateKeySlotId::UserPrivateKey,
                UnsignedSharedKeyNamespace::OrganizationKey,
                ctx,
            ) {
                Err(e) => {
                    tracing::error!("Failed to decapsulate organization key: {}", e);
                    return Err(e.into());
                }
                Ok(org_symmetric_key) => {
                    tracing::info!(
                        org_id = %org_id,
                        "Successfully decapsulated organization key for org",
                    );
                    ctx.persist_symmetric_key(
                        org_symmetric_key,
                        SymmetricKeySlotId::Organization(org_id),
                    )?;
                }
            }
        }

        Ok(())
    }
}

#[cfg(all(test, feature = "internal"))]
mod tests {
    // Clippy's automatic test-code exemption for `unwrap_used` keys off a bare
    // `#[cfg(test)]` and doesn't trigger when extra cfg predicates are present.
    #![allow(clippy::unwrap_used)]

    use bitwarden_crypto::{
        PublicKey, PublicKeyEncryptionAlgorithm, SymmetricCryptoKey, SymmetricKeyAlgorithm,
    };

    use super::*;

    /// A key store holding only a user private key of the given algorithm.
    fn store_with_user_private_key(
        algorithm: PublicKeyEncryptionAlgorithm,
    ) -> (KeyStore<KeySlotIds>, PublicKey) {
        let store = KeyStore::<KeySlotIds>::default();
        let public_key = {
            let mut ctx = store.context_mut();
            let private_key = ctx.make_private_key(algorithm);
            ctx.persist_private_key(private_key, PrivateKeySlotId::UserPrivateKey)
                .unwrap();
            ctx.get_public_key(PrivateKeySlotId::UserPrivateKey)
                .unwrap()
        };
        (store, public_key)
    }

    /// Make a new symmetric key and encapsulate it to `public_key`.
    fn make_shared_key(
        public_key: &PublicKey,
        namespace: UnsignedSharedKeyNamespace,
    ) -> (UnsignedSharedKey, SymmetricCryptoKey) {
        let store = KeyStore::<KeySlotIds>::default();
        let mut ctx = store.context_mut();
        let key = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);
        let shared_key = UnsignedSharedKey::encapsulate(key, public_key, namespace, &ctx).unwrap();
        #[allow(deprecated)]
        let key = ctx.dangerous_get_symmetric_key(key).unwrap().clone();
        (shared_key, key)
    }

    fn get_symmetric_key(
        store: &KeyStore<KeySlotIds>,
        slot: SymmetricKeySlotId,
    ) -> Option<SymmetricCryptoKey> {
        let ctx = store.context();
        #[allow(deprecated)]
        ctx.dangerous_get_symmetric_key(slot).ok().cloned()
    }

    #[test]
    fn test_set_org_crypto_decapsulates_provider_keys_without_org_keys() {
        let (store, public_key) =
            store_with_user_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let provider_id = ProviderId::new_v4();
        let (shared_key, key) =
            make_shared_key(&public_key, UnsignedSharedKeyNamespace::ProviderKey);

        EncryptionSettings::set_org_crypto(vec![], Some(vec![(provider_id, shared_key)]), &store)
            .unwrap();

        assert_eq!(
            get_symmetric_key(&store, SymmetricKeySlotId::Provider(provider_id)),
            Some(key)
        );
    }

    #[test]
    fn test_set_org_crypto_composite_provider_key() {
        let (store, public_key) =
            store_with_user_private_key(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);
        let provider_id = ProviderId::new_v4();
        let (shared_key, key) =
            make_shared_key(&public_key, UnsignedSharedKeyNamespace::ProviderKey);

        EncryptionSettings::set_org_crypto(vec![], Some(vec![(provider_id, shared_key)]), &store)
            .unwrap();

        assert_eq!(
            get_symmetric_key(&store, SymmetricKeySlotId::Provider(provider_id)),
            Some(key)
        );
    }

    #[test]
    fn test_set_org_crypto_rejects_composite_provider_key_with_wrong_namespace() {
        let (store, public_key) =
            store_with_user_private_key(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);
        let provider_id = ProviderId::new_v4();
        let (shared_key, _) =
            make_shared_key(&public_key, UnsignedSharedKeyNamespace::OrganizationKey);

        EncryptionSettings::set_org_crypto(vec![], Some(vec![(provider_id, shared_key)]), &store)
            .unwrap();

        assert!(
            !store
                .context()
                .has_symmetric_key(SymmetricKeySlotId::Provider(provider_id))
        );
    }

    #[test]
    fn test_set_org_crypto_empty_provider_keys_clear_provider_slots() {
        let (store, public_key) =
            store_with_user_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let provider_id = ProviderId::new_v4();
        let (shared_key, _) = make_shared_key(&public_key, UnsignedSharedKeyNamespace::ProviderKey);
        EncryptionSettings::set_org_crypto(vec![], Some(vec![(provider_id, shared_key)]), &store)
            .unwrap();

        EncryptionSettings::set_org_crypto(vec![], Some(vec![]), &store).unwrap();

        assert!(
            !store
                .context()
                .has_symmetric_key(SymmetricKeySlotId::Provider(provider_id))
        );
    }

    #[test]
    fn test_set_org_crypto_replaces_provider_slots() {
        let (store, public_key) =
            store_with_user_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let old_provider_id = ProviderId::new_v4();
        let new_provider_id = ProviderId::new_v4();
        let (old_shared_key, _) =
            make_shared_key(&public_key, UnsignedSharedKeyNamespace::ProviderKey);
        let (new_shared_key, new_key) =
            make_shared_key(&public_key, UnsignedSharedKeyNamespace::ProviderKey);
        EncryptionSettings::set_org_crypto(
            vec![],
            Some(vec![(old_provider_id, old_shared_key)]),
            &store,
        )
        .unwrap();

        EncryptionSettings::set_org_crypto(
            vec![],
            Some(vec![(new_provider_id, new_shared_key)]),
            &store,
        )
        .unwrap();

        assert!(
            !store
                .context()
                .has_symmetric_key(SymmetricKeySlotId::Provider(old_provider_id))
        );
        assert_eq!(
            get_symmetric_key(&store, SymmetricKeySlotId::Provider(new_provider_id)),
            Some(new_key)
        );
    }

    #[test]
    fn test_set_org_crypto_without_provider_keys_leaves_provider_slots() {
        let (store, public_key) =
            store_with_user_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let provider_id = ProviderId::new_v4();
        let org_id = OrganizationId::new_v4();
        let (provider_shared_key, provider_key) =
            make_shared_key(&public_key, UnsignedSharedKeyNamespace::ProviderKey);
        let (org_shared_key, _) =
            make_shared_key(&public_key, UnsignedSharedKeyNamespace::OrganizationKey);
        EncryptionSettings::set_org_crypto(
            vec![],
            Some(vec![(provider_id, provider_shared_key)]),
            &store,
        )
        .unwrap();

        EncryptionSettings::set_org_crypto(vec![(org_id, org_shared_key)], None, &store).unwrap();

        assert_eq!(
            get_symmetric_key(&store, SymmetricKeySlotId::Provider(provider_id)),
            Some(provider_key)
        );
    }

    #[test]
    fn test_set_org_crypto_skips_corrupt_provider_key() {
        let (store, public_key) =
            store_with_user_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let (_, other_public_key) =
            store_with_user_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let bad_provider_id = ProviderId::new_v4();
        let good_provider_id = ProviderId::new_v4();
        let org_id = OrganizationId::new_v4();
        // Encapsulated to a different public key, so it can't be decapsulated
        let (bad_shared_key, _) =
            make_shared_key(&other_public_key, UnsignedSharedKeyNamespace::ProviderKey);
        let (good_shared_key, good_key) =
            make_shared_key(&public_key, UnsignedSharedKeyNamespace::ProviderKey);
        let (org_shared_key, org_key) =
            make_shared_key(&public_key, UnsignedSharedKeyNamespace::OrganizationKey);

        EncryptionSettings::set_org_crypto(
            vec![(org_id, org_shared_key)],
            Some(vec![
                (bad_provider_id, bad_shared_key),
                (good_provider_id, good_shared_key),
            ]),
            &store,
        )
        .unwrap();

        assert!(
            !store
                .context()
                .has_symmetric_key(SymmetricKeySlotId::Provider(bad_provider_id))
        );
        assert_eq!(
            get_symmetric_key(&store, SymmetricKeySlotId::Provider(good_provider_id)),
            Some(good_key)
        );
        assert_eq!(
            get_symmetric_key(&store, SymmetricKeySlotId::Organization(org_id)),
            Some(org_key)
        );
    }

    #[test]
    fn test_set_org_crypto_provider_keys_without_private_key_fails() {
        let (_, public_key) =
            store_with_user_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let store = KeyStore::<KeySlotIds>::default();
        let (shared_key, _) = make_shared_key(&public_key, UnsignedSharedKeyNamespace::ProviderKey);

        let result = EncryptionSettings::set_org_crypto(
            vec![],
            Some(vec![(ProviderId::new_v4(), shared_key)]),
            &store,
        );

        assert!(matches!(
            result,
            Err(EncryptionSettingsError::MissingPrivateKey(_))
        ));
    }
}
