use std::sync::Arc;

use bitwarden_core::{
    ApiError, Client, FromClient, MissingFieldError, NotAuthenticatedError,
    client::{ApiConfigurations, FromClientPart},
    key_management::{KeySlotIds, MasterPasswordError},
};
use bitwarden_crypto::KeyStore;
use bitwarden_error::bitwarden_error;
use bitwarden_organization_crypto::account_recovery::{
    AccountRecoveryMakeError, AccountRecoveryMakeUntrustedError,
};
use thiserror::Error;

/// Errors returned from [`AccountRecoveryMemberClient`] operations.
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum AccountRecoveryMemberError {
    /// The request failed as a whole.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// A required field was missing from the server response.
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    /// No user is signed in, so the member enrolling cannot be identified.
    #[error(transparent)]
    NotAuthenticated(#[from] NotAuthenticatedError),
    /// The organization's public key is not valid base64, or not a valid public key.
    #[error("The organization's public key is malformed")]
    InvalidOrganizationPublicKey,
    /// The member's master password unlock data is not available, so the master password hash
    /// cannot be derived.
    #[error("The master password unlock data is unavailable")]
    MissingMasterPasswordUnlockData,
    /// Deriving the master password hash failed.
    #[error(transparent)]
    MasterPassword(#[from] MasterPasswordError),
    /// The member's user key could not be encapsulated to the organization's public key, which the
    /// member trusted by confirming its fingerprint phrase. A phrase that does not match the key
    /// the server returned fails here.
    #[error(transparent)]
    AccountRecoveryMake(#[from] AccountRecoveryMakeError),
    /// The member's user key could not be encapsulated to the organization's public key, which was
    /// used without being verified.
    #[error(transparent)]
    AccountRecoveryMakeUntrusted(#[from] AccountRecoveryMakeUntrustedError),
    /// A cryptographic operation failed.
    #[error(transparent)]
    Crypto(#[from] bitwarden_crypto::CryptoError),
}

/// Client for the signed-in member's own enrollment into an organization's account recovery.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
#[bitwarden_ffi::wasm_object]
pub struct AccountRecoveryMemberClient {
    pub(crate) client: Client,
    pub(crate) key_store: KeyStore<KeySlotIds>,
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

/// Extension trait exposing [`AccountRecoveryMemberClient`] on [`Client`].
pub trait AccountRecoveryMemberClientExt {
    /// Account recovery operations of the signed-in organization member.
    fn account_recovery_member(&self) -> AccountRecoveryMemberClient;
}

// Implemented by hand rather than derived, because `Client` is not a `FromClientPart` and the
// enrollment operations need it for the signed-in user's id and the state bridge.
impl FromClient for AccountRecoveryMemberClient {
    fn from_client(client: &Client) -> Self {
        Self {
            client: client.clone(),
            key_store: FromClientPart::get_part(client),
            api_configurations: FromClientPart::get_part(client),
        }
    }
}

impl AccountRecoveryMemberClientExt for Client {
    fn account_recovery_member(&self) -> AccountRecoveryMemberClient {
        AccountRecoveryMemberClient::from_client(self)
    }
}
