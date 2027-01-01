use bitwarden_core::{
    auth::{AuthRequestResponse, auth_client::AuthClient},
    key_management::{
        KeySlotIds, MasterPasswordAuthenticationData, MasterPasswordUnlockData,
        account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::{
    CryptoError, Kdf, KeyStore, PublicKey, PublicKeyEncryptionAlgorithm, SymmetricCryptoKey,
    SymmetricKeyAlgorithm, UnsignedSharedKey,
};
use bitwarden_organization_crypto_management::{
    OrganizationKeyAlgorithms, OrganizationKeyPair, make_new_organization_keys,
};
use thiserror::Error;

use crate::SeederClient;

/// Makes new keys.
///
/// The client does not keep the new keys. Load them with [`crate::KeyLoadingClient`] to use them.
#[derive(uniffi::Object)]
pub struct KeyCreationClient {
    auth: AuthClient,
    key_store: KeyStore<KeySlotIds>,
}

/// The input of a master password registration.
#[derive(uniffi::Record)]
pub struct MasterPasswordRegistrationRequest {
    /// The email address.
    pub email: String,
    /// The master password.
    pub master_password: String,
}

/// The keys of a new master password account with user encryption V1.
#[derive(uniffi::Record)]
pub struct V1MasterPasswordRegistrationResponse {
    /// The master password authentication data.
    pub master_password_authentication: MasterPasswordAuthenticationData,
    /// The master password unlock data.
    pub master_password_unlock: MasterPasswordUnlockData,
    /// The public key of the account.
    pub public_key: String,
    /// The account cryptographic state, which contains the wrapped private key.
    pub account_cryptographic_state: WrappedAccountCryptographicState,
    /// The raw user key, base64 encoded. A client never sends it to the server. The Seeder API
    /// returns it, and its callers pass it back to seed more data for the account.
    pub user_key: String,
}

/// The keys of a new organization.
#[derive(uniffi::Record)]
pub struct OrganizationKeysResponse {
    /// The organization key, encapsulated to the public key of the owner.
    pub encapsulated_organization_key: UnsignedSharedKey,
    /// The key pair of the organization.
    pub key_pair: OrganizationKeyPair,
    /// The raw organization key, base64 encoded. A client never sends it to the server. The Seeder
    /// API returns it, and its callers pass it back to seed more data for the organization.
    pub organization_key: String,
}

/// Errors that can occur when making keys.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum KeyCreationError {
    /// The SDK does not accept the KDF settings. For PBKDF2, it accepts 5,000 iterations or more.
    #[error("The KDF settings must not be below the minimum")]
    InsufficientKdf,
    /// The SDK could not create or wrap the keys.
    #[error("The keys could not be created")]
    KeyCreationFailed,
    /// The new user key could not be unwrapped with the master password.
    #[error("The user key could not be unwrapped with the master password")]
    UserKeyUnwrapFailed,
}

#[uniffi::export]
impl SeederClient {
    /// Key creation operations.
    pub fn key_creation(&self) -> KeyCreationClient {
        KeyCreationClient {
            auth: self.0.auth(),
            key_store: self.0.internal.get_key_store().clone(),
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl KeyCreationClient {
    /// Makes the keys of a new master password account with user encryption V1.
    pub fn make_v1_master_password_registration(
        &self,
        request: MasterPasswordRegistrationRequest,
        kdf: Kdf,
    ) -> Result<V1MasterPasswordRegistrationResponse, KeyCreationError> {
        let MasterPasswordRegistrationRequest {
            email,
            master_password,
        } = request;
        // The clients send the salt in this form.
        let salt = email.trim().to_lowercase();

        let registration = self
            .auth
            .make_register_keys(salt.clone(), master_password.clone(), kdf.clone())
            .map_err(|error| match error {
                CryptoError::InsufficientKdfParameters => KeyCreationError::InsufficientKdf,
                _ => KeyCreationError::KeyCreationFailed,
            })?;

        let master_password_authentication = MasterPasswordAuthenticationData {
            kdf: kdf.clone(),
            salt: salt.clone(),
            master_password_authentication_hash: registration.master_password_hash,
        };
        let master_password_unlock = MasterPasswordUnlockData {
            kdf,
            master_key_wrapped_user_key: registration.encrypted_user_key,
            salt,
            contained_key_id: None,
        };

        // The registration returns the user key only in its wrapped form.
        let mut ctx = self.key_store.context();
        let user_key = master_password_unlock
            .unwrap_to_context(&master_password, &mut ctx)
            .map_err(|_| KeyCreationError::UserKeyUnwrapFailed)?;
        #[expect(deprecated)]
        let user_key = ctx
            .dangerous_get_symmetric_key(user_key)
            .expect("The key is in the context")
            .to_base64()
            .to_string();

        Ok(V1MasterPasswordRegistrationResponse {
            master_password_authentication,
            master_password_unlock,
            public_key: registration.keys.public.to_string(),
            account_cryptographic_state: WrappedAccountCryptographicState::V1 {
                private_key: registration.keys.private,
            },
            user_key,
        })
    }

    /// Makes the keys of a new organization: an AES-256-CBC-HMAC organization key and an RSA-2048
    /// key pair. The keys of the owner do not have to be loaded.
    pub fn make_organization_keys(
        &self,
        owner_public_key: PublicKey,
    ) -> Result<OrganizationKeysResponse, KeyCreationError> {
        let mut ctx = self.key_store.context();
        let (organization_key, keys) = make_new_organization_keys(
            &owner_public_key,
            OrganizationKeyAlgorithms {
                organization_key: SymmetricKeyAlgorithm::Aes256CbcHmac,
                key_pair: PublicKeyEncryptionAlgorithm::RsaOaepSha1,
            },
            &mut ctx,
        )
        .map_err(|_| KeyCreationError::KeyCreationFailed)?;
        #[expect(deprecated)]
        let organization_key = ctx
            .dangerous_get_symmetric_key(organization_key)
            .expect("The key is in the context")
            .to_base64()
            .to_string();

        Ok(OrganizationKeysResponse {
            encapsulated_organization_key: keys.organization_key,
            key_pair: keys.key_pair,
            organization_key,
        })
    }

    /// Makes the key pair and the access code of a new auth request.
    pub async fn make_auth_request(
        &self,
        email: String,
    ) -> Result<AuthRequestResponse, KeyCreationError> {
        self.auth
            .new_auth_request(&email)
            .await
            .map_err(|_| KeyCreationError::KeyCreationFailed)
    }

    /// Makes the key of a new provider. Returns the raw key, base64 encoded. A client never sends
    /// it to the server. The Seeder API returns it, and its callers pass it back to seed more data
    /// for the provider.
    pub fn make_provider_key(&self) -> String {
        SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac)
            .to_base64()
            .to_string()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::num::NonZeroU32;

    use bitwarden_core::{OrganizationId, UserId, key_management::PrivateKeySlotId};
    use bitwarden_crypto::UnsignedSharedKeyNamespace;

    use super::*;
    use crate::OrganizationAccountKeys;

    pub(crate) async fn client_with_new_account() -> SeederClient {
        let client = SeederClient::new();
        let registration = client
            .key_creation()
            .make_v1_master_password_registration(
                MasterPasswordRegistrationRequest {
                    email: "owner@example.com".to_string(),
                    master_password: "asdfasdfasdf".to_string(),
                },
                Kdf::PBKDF2 {
                    iterations: NonZeroU32::new(5000).unwrap(),
                },
            )
            .unwrap();
        client
            .key_loading()
            .load_user_keys(
                UserId::new_v4(),
                registration.user_key,
                registration.account_cryptographic_state,
                false,
            )
            .await
            .unwrap();
        client
    }

    fn user_public_key(client: &SeederClient) -> PublicKey {
        let ctx = client.0.internal.get_key_store().context();
        ctx.get_public_key(PrivateKeySlotId::UserPrivateKey)
            .unwrap()
    }

    /// Makes an organization that the user of the client owns, and loads its keys.
    pub(crate) async fn load_new_organization(client: &SeederClient) -> OrganizationId {
        let owner_public_key = user_public_key(client);
        load_new_organization_of(client, owner_public_key).await
    }

    /// Makes an organization with another owner, and loads its keys.
    pub(crate) async fn load_new_organization_of(
        client: &SeederClient,
        owner_public_key: PublicKey,
    ) -> OrganizationId {
        let organization_id = OrganizationId::new_v4();
        let keys = client
            .key_creation()
            .make_organization_keys(owner_public_key)
            .unwrap();
        client
            .key_loading()
            .load_organization_keys(
                organization_id,
                keys.organization_key,
                OrganizationAccountKeys::V1 {
                    wrapped_private_key: keys.key_pair.wrapped_private_key.to_string(),
                },
            )
            .await
            .unwrap();
        organization_id
    }

    #[tokio::test]
    async fn registered_v1_account_loads_with_the_returned_keys() {
        let client = client_with_new_account().await;

        let ctx = client.0.internal.get_key_store().context();
        assert!(ctx.has_private_key(PrivateKeySlotId::UserPrivateKey));
    }

    #[test]
    fn registration_salt_is_the_normalized_email() {
        let registration = SeederClient::new()
            .key_creation()
            .make_v1_master_password_registration(
                MasterPasswordRegistrationRequest {
                    email: " Owner@Example.com ".to_string(),
                    master_password: "asdfasdfasdf".to_string(),
                },
                Kdf::PBKDF2 {
                    iterations: NonZeroU32::new(5000).unwrap(),
                },
            )
            .unwrap();

        assert_eq!(
            registration.master_password_authentication.salt,
            "owner@example.com"
        );
        assert_eq!(
            registration.master_password_unlock.salt,
            "owner@example.com"
        );
    }

    #[tokio::test]
    async fn new_organization_loads_with_the_returned_keys() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;

        let ctx = client.0.internal.get_key_store().context();
        assert!(ctx.has_private_key(PrivateKeySlotId::Organization(organization_id)));
    }

    #[tokio::test]
    async fn owner_opens_the_organization_key_made_without_the_owner_keys() {
        let owner = client_with_new_account().await;

        let keys = SeederClient::new()
            .key_creation()
            .make_organization_keys(user_public_key(&owner))
            .unwrap();

        let mut ctx = owner.0.internal.get_key_store().context();
        let organization_key = keys
            .encapsulated_organization_key
            .decapsulate(
                PrivateKeySlotId::UserPrivateKey,
                UnsignedSharedKeyNamespace::OrganizationKey,
                &mut ctx,
            )
            .unwrap();
        #[expect(deprecated)]
        let organization_key = ctx.dangerous_get_symmetric_key(organization_key).unwrap();
        assert_eq!(
            organization_key.to_base64().to_string(),
            keys.organization_key
        );
    }
}
