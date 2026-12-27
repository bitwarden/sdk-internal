use bitwarden_core::{
    auth::{AuthRequestResponse, auth_client::AuthClient},
    key_management::{
        KeySlotIds, MasterPasswordAuthenticationData, MasterPasswordUnlockData, PrivateKeySlotId,
        account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::{
    CryptoError, Kdf, KeyStore, SymmetricCryptoKey, SymmetricKeyAlgorithm, UnsignedSharedKey,
    UnsignedSharedKeyNamespace,
};
use bitwarden_organization_crypto_management::{
    MakeOrganizationKeysError, OrganizationCryptoManagementClient,
    OrganizationCryptoManagementClientExt, OrganizationKeyPair,
};
use thiserror::Error;

use crate::SeederClient;

/// Makes new keys.
///
/// The client does not keep the new keys. Load them with [`crate::KeyLoadingClient`] to use them.
#[derive(uniffi::Object)]
pub struct KeyCreationClient {
    auth: AuthClient,
    organization_crypto_management: OrganizationCryptoManagementClient,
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
    /// The organization key, encapsulated to the public key of the loaded user.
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
    /// The client has no user keys.
    #[error("The user keys must be loaded first")]
    MissingUserKeys,
    /// The new organization key could not be decapsulated with the private key of the user.
    #[error("The organization key could not be decapsulated with the private key of the user")]
    OrganizationKeyDecapsulationFailed,
}

#[uniffi::export]
impl SeederClient {
    /// Key creation operations.
    pub fn key_creation(&self) -> KeyCreationClient {
        KeyCreationClient {
            auth: self.0.auth(),
            organization_crypto_management: self.0.organization_crypto_management(),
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

        let registration = self
            .auth
            .make_register_keys(email.clone(), master_password.clone(), kdf.clone())
            .map_err(|error| match error {
                CryptoError::InsufficientKdfParameters => KeyCreationError::InsufficientKdf,
                _ => KeyCreationError::KeyCreationFailed,
            })?;

        let master_password_authentication = MasterPasswordAuthenticationData {
            kdf: kdf.clone(),
            salt: email.clone(),
            master_password_authentication_hash: registration.master_password_hash,
        };
        let master_password_unlock = MasterPasswordUnlockData {
            kdf,
            master_key_wrapped_user_key: registration.encrypted_user_key,
            salt: email,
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

    /// Makes the keys of a new organization for the loaded user.
    pub async fn make_organization_keys(
        &self,
    ) -> Result<OrganizationKeysResponse, KeyCreationError> {
        let keys = self
            .organization_crypto_management
            .make_org_keys()
            .await
            .map_err(|error| match error {
                MakeOrganizationKeysError::NotUnlocked => KeyCreationError::MissingUserKeys,
                MakeOrganizationKeysError::NoKey | MakeOrganizationKeysError::Crypto(_) => {
                    KeyCreationError::KeyCreationFailed
                }
            })?;

        // The SDK returns the organization key only in its encapsulated form.
        let mut ctx = self.key_store.context();
        let organization_key = keys
            .organization_key
            .decapsulate(
                PrivateKeySlotId::UserPrivateKey,
                UnsignedSharedKeyNamespace::OrganizationKey,
                &mut ctx,
            )
            .map_err(|_| KeyCreationError::OrganizationKeyDecapsulationFailed)?;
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

    use bitwarden_core::{OrganizationId, UserId};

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
                UserId::new_v4().to_string(),
                registration.user_key,
                registration.account_cryptographic_state,
                false,
            )
            .await
            .unwrap();
        client
    }

    pub(crate) async fn load_new_organization(client: &SeederClient) -> OrganizationId {
        let organization_id = OrganizationId::new_v4();
        let keys = client
            .key_creation()
            .make_organization_keys()
            .await
            .unwrap();
        client
            .key_loading()
            .load_organization_keys(
                organization_id.to_string(),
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

    #[tokio::test]
    async fn new_organization_loads_with_the_returned_keys() {
        let client = client_with_new_account().await;
        let organization_id = load_new_organization(&client).await;

        let ctx = client.0.internal.get_key_store().context();
        assert!(ctx.has_private_key(PrivateKeySlotId::Organization(organization_id)));
    }
}
