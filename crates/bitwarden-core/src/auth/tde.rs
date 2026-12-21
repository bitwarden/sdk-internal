use bitwarden_crypto::{
    DeviceKey, EncString, Kdf, PublicKey, SymmetricCryptoKey, SymmetricKeyAlgorithm,
    TrustDeviceResponse, UnsignedSharedKey, UnsignedSharedKeyNamespace, UserKey,
};
use bitwarden_encoding::B64;

use crate::{
    Client, client::encryption_settings::EncryptionSettingsError,
    key_management::account_cryptographic_state::WrappedAccountCryptographicState,
};

/// This function generates a new user key and key pair, initializes the client's crypto with the
/// generated user key, and encrypts the user key with the organization public key for admin
/// password reset. If remember_device is true, it also generates a device key.
pub(super) async fn make_register_tde_keys(
    client: &Client,
    email: String,
    org_public_key: B64,
    remember_device: bool,
) -> Result<RegisterTdeKeyResponse, EncryptionSettingsError> {
    let public_key = PublicKey::from_encoded(org_public_key.as_bytes())?;

    let user_key = UserKey::new(SymmetricCryptoKey::make(
        SymmetricKeyAlgorithm::Aes256CbcHmac,
    ));
    let key_pair = user_key.make_key_pair()?;

    // Account recovery enrollment
    let admin_reset = {
        let mut ctx = client.internal.get_key_store().context();
        let user_key_id = ctx.add_local_symmetric_key(user_key.0.clone());
        UnsignedSharedKey::encapsulate(
            user_key_id,
            &public_key,
            UnsignedSharedKeyNamespace::AccountRecovery,
            &ctx,
        )?
    };

    let device_key = if remember_device {
        Some(DeviceKey::trust_device(&user_key.0)?)
    } else {
        None
    };

    client.internal.initialize_user_crypto_decrypted_key(
        user_key.0,
        // TODO (https://bitwarden.atlassian.net/browse/PM-21771) Signing keys are not supported on registration yet. This needs to be changed as
        // soon as registration is supported.
        WrappedAccountCryptographicState::V1 {
            private_key: key_pair.private.clone(),
        },
        &None,
    )?;

    client
        .internal
        .set_login_method(crate::client::LoginMethod::User(
            crate::client::UserLoginMethod::Username {
                client_id: "".to_owned(),
                email,
                kdf: Kdf::default_pbkdf2(),
            },
        ))
        .await;

    Ok(RegisterTdeKeyResponse {
        private_key: key_pair.private,
        public_key: key_pair.public,

        admin_reset,
        device_key,
    })
}

#[allow(missing_docs)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct RegisterTdeKeyResponse {
    pub private_key: EncString,
    pub public_key: B64,

    pub admin_reset: UnsignedSharedKey,
    pub device_key: Option<TrustDeviceResponse>,
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{KeyStore, PrivateKey, PublicKeyEncryptionAlgorithm};

    use super::*;
    use crate::key_management::{KeySlotIds, SymmetricKeySlotId};

    /// The organization decapsulates the user key the client was initialized with.
    async fn assert_admin_reset_round_trip(algorithm: PublicKeyEncryptionAlgorithm) {
        let client = Client::new_test(None);
        let organization_key = PrivateKey::make(algorithm);
        let org_public_key = B64::from(organization_key.to_public_key().to_encoded().unwrap());

        let response = make_register_tde_keys(
            &client,
            "test@bitwarden.com".to_owned(),
            org_public_key,
            false,
        )
        .await
        .unwrap();

        let organization_store = KeyStore::<KeySlotIds>::default();
        let mut organization_ctx = organization_store.context_mut();
        let organization_key = organization_ctx.add_local_private_key(organization_key);
        let decapsulated_key = response
            .admin_reset
            .decapsulate(
                organization_key,
                UnsignedSharedKeyNamespace::AccountRecovery,
                &mut organization_ctx,
            )
            .unwrap();
        let client_ctx = client.internal.get_key_store().context();

        #[expect(deprecated)]
        let (decapsulated_key, user_key) = (
            organization_ctx
                .dangerous_get_symmetric_key(decapsulated_key)
                .unwrap(),
            client_ctx
                .dangerous_get_symmetric_key(SymmetricKeySlotId::User)
                .unwrap(),
        );
        assert_eq!(decapsulated_key, user_key);
    }

    #[tokio::test]
    async fn test_make_register_tde_keys_rsa_organization_key() {
        assert_admin_reset_round_trip(PublicKeyEncryptionAlgorithm::RsaOaepSha1).await;
    }

    #[tokio::test]
    async fn test_make_register_tde_keys_composite_organization_key() {
        assert_admin_reset_round_trip(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384).await;
    }
}
