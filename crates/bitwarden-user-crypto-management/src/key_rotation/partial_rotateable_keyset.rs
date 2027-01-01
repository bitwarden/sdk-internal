use std::str::FromStr;

use bitwarden_api_api::models::{
    OtherDeviceKeysUpdateRequestModel, PasskeyKeyDataResponseModel,
    TrustedDeviceKeyDataResponseModel, WebAuthnLoginRotateKeyRequestModel,
};
#[cfg(test)]
use bitwarden_core::key_management::PrivateKeySlotId;
use bitwarden_core::{
    key_management::{KeySlotIds, SymmetricKeySlotId},
    require,
};
#[cfg(test)]
use bitwarden_crypto::PublicKeyEncryptionAlgorithm;
use bitwarden_crypto::{
    Decryptable, EncString, KeyStoreContext, PrimitiveEncryptable, PublicKey, UnsignedSharedKey,
    UnsignedSharedKeyNamespace,
};

use crate::key_rotation::KeyRotationDataParseError;

/// A version of a rotateable keyset, missing the upstream-key-encrypted-private-key.
/// This can only be used to re-share the downstream-key (in this case the user-key) with the
/// key-set.
pub(super) struct PartialRotateableKeyset {
    pub(super) id: uuid::Uuid,
    pub(super) encrypted_public_key: EncString,
    pub(super) encrypted_user_key: UnsignedSharedKey,
    /// Namespace the user key is encapsulated under: trusted device or passkey PRF.
    namespace: UnsignedSharedKeyNamespace,
}

impl From<PartialRotateableKeyset> for OtherDeviceKeysUpdateRequestModel {
    fn from(val: PartialRotateableKeyset) -> Self {
        OtherDeviceKeysUpdateRequestModel {
            device_id: val.id,
            encrypted_public_key: val.encrypted_public_key.to_string(),
            encrypted_user_key: val.encrypted_user_key.to_string(),
        }
    }
}

impl From<PartialRotateableKeyset> for WebAuthnLoginRotateKeyRequestModel {
    fn from(val: PartialRotateableKeyset) -> Self {
        WebAuthnLoginRotateKeyRequestModel {
            id: val.id,
            encrypted_public_key: val.encrypted_public_key.to_string(),
            encrypted_user_key: val.encrypted_user_key.to_string(),
        }
    }
}

impl TryFrom<TrustedDeviceKeyDataResponseModel> for PartialRotateableKeyset {
    type Error = KeyRotationDataParseError;

    fn try_from(d: TrustedDeviceKeyDataResponseModel) -> Result<Self, Self::Error> {
        Ok(Self {
            id: require!(d.id),
            encrypted_public_key: EncString::from_str(&require!(d.encrypted_public_key))?,
            encrypted_user_key: UnsignedSharedKey::from_str(&require!(d.encrypted_user_key))?,
            namespace: UnsignedSharedKeyNamespace::TrustedDeviceEncryption,
        })
    }
}

impl TryFrom<PasskeyKeyDataResponseModel> for PartialRotateableKeyset {
    type Error = KeyRotationDataParseError;

    fn try_from(p: PasskeyKeyDataResponseModel) -> Result<Self, Self::Error> {
        Ok(Self {
            id: require!(p.id),
            encrypted_public_key: EncString::from_str(&require!(p.encrypted_public_key))?,
            encrypted_user_key: UnsignedSharedKey::from_str(&require!(p.encrypted_user_key))?,
            namespace: UnsignedSharedKeyNamespace::PasskeyPrf,
        })
    }
}

impl PartialRotateableKeyset {
    /// Makes a new `PartialRotateableKeyset` by re-encrypting the user-key. Specifically,
    /// the user-key-encrypted-public-key is re-encrypted for the new user-key, and the
    /// public-key-encrypted-user-key is re-created for the new user-key.
    #[bitwarden_logging::instrument(fields(current_user_key_id = ?current_user_key_id, new_user_key_id = ?new_user_key_id))]
    pub(super) fn rotate_userkey(
        &self,
        current_user_key_id: SymmetricKeySlotId,
        new_user_key_id: SymmetricKeySlotId,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> Result<PartialRotateableKeyset, ()> {
        let public_key: PublicKey = self
            .encrypted_public_key
            .decrypt(ctx, current_user_key_id)
            .map_err(|_| ())?;
        let reencrypted_user_key =
            UnsignedSharedKey::encapsulate(new_user_key_id, &public_key, self.namespace, ctx)
                .map_err(|_| ())?;
        let reencrypted_public_key = public_key.encrypt(ctx, new_user_key_id).map_err(|_| ())?;
        Ok(PartialRotateableKeyset {
            id: self.id,
            encrypted_public_key: reencrypted_public_key,
            encrypted_user_key: reencrypted_user_key,
            namespace: self.namespace,
        })
    }

    /// Makes a test `PartialRotateableKeyset` for the given downstream key.
    /// The private key is stored on the context since it is no present on the partial keyset.
    #[cfg(test)]
    pub(crate) fn make_test_keyset(
        algorithm: PublicKeyEncryptionAlgorithm,
        downstream_key_id: SymmetricKeySlotId,
        namespace: UnsignedSharedKeyNamespace,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> (Self, PrivateKeySlotId) {
        let private_key = ctx.make_private_key(algorithm);
        let public_key = ctx.get_public_key(private_key).unwrap();
        let encrypted_public_key = public_key.encrypt(ctx, downstream_key_id).unwrap();
        let encrypted_user_key =
            UnsignedSharedKey::encapsulate(downstream_key_id, &public_key, namespace, ctx).unwrap();
        (
            PartialRotateableKeyset {
                id: uuid::Uuid::new_v4(),
                encrypted_public_key,
                encrypted_user_key,
                namespace,
            },
            private_key,
        )
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::key_management::KeySlotIds;
    use bitwarden_crypto::KeyStore;

    use super::*;

    fn assert_keyset_reencrypt(algorithm: PublicKeyEncryptionAlgorithm) {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();
        let old_user_key = ctx.generate_symmetric_key();
        let new_user_key = ctx.generate_symmetric_key();
        let (keyset, private_key) = PartialRotateableKeyset::make_test_keyset(
            algorithm,
            old_user_key,
            UnsignedSharedKeyNamespace::TrustedDeviceEncryption,
            &mut ctx,
        );

        let reencrypted = keyset
            .rotate_userkey(old_user_key, new_user_key, &mut ctx)
            .expect("reencrypt should succeed");

        // The private key of the keyset decapsulates the new user key
        let decapsulated = reencrypted
            .encrypted_user_key
            .decapsulate(
                private_key,
                UnsignedSharedKeyNamespace::TrustedDeviceEncryption,
                &mut ctx,
            )
            .expect("decapsulation should succeed");
        #[expect(deprecated)]
        let (decapsulated, new_user_key_value) = (
            ctx.dangerous_get_symmetric_key(decapsulated).unwrap(),
            ctx.dangerous_get_symmetric_key(new_user_key).unwrap(),
        );
        assert_eq!(decapsulated, new_user_key_value);

        // The new user key decrypts the unchanged public key
        let public_key: PublicKey = reencrypted
            .encrypted_public_key
            .decrypt(&mut ctx, new_user_key)
            .expect("decryption should succeed");
        assert_eq!(public_key, ctx.get_public_key(private_key).unwrap());
    }

    #[test]
    fn test_keyset_reencrypt_rsa() {
        assert_keyset_reencrypt(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
    }

    #[test]
    fn test_keyset_reencrypt_post_quantum() {
        assert_keyset_reencrypt(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);
    }
}
