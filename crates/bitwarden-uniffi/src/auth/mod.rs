use bitwarden_auth::AuthClientExt;
use bitwarden_core::{
    AuthRequestId,
    auth::{
        AuthRequestFingerprint, AuthRequestResponse, AuthRequestType, KeyConnectorResponse,
        RegisterKeyResponse, RegisterTdeKeyResponse, password::MasterPasswordPolicyOptions,
    },
};
use bitwarden_crypto::{
    EncString, HashPurpose, Kdf, TrustDeviceResponse, UnsignedSharedKey,
    safe::PasswordProtectedKeyEnvelope,
};
use bitwarden_encoding::B64;

use crate::{
    auth::{login::LoginClient, registration::RegistrationClient},
    error::Result,
};

mod login;
mod registration;

#[derive(uniffi::Object)]
pub struct AuthClient(pub(crate) bitwarden_core::Client);

#[uniffi::export(async_runtime = "tokio")]
impl AuthClient {
    /// Client for initializing user account cryptography and unlock methods after JIT provisioning
    pub fn registration(&self) -> RegistrationClient {
        RegistrationClient(self.0.clone())
    }

    /// Client for login functionality
    pub fn login(&self) -> LoginClient {
        LoginClient(self.0.auth_new().login())
    }

    /// Calculate Password Strength
    pub fn password_strength(
        &self,
        password: String,
        email: String,
        additional_inputs: Vec<String>,
    ) -> u8 {
        self.0
            .auth()
            .password_strength(password, email, additional_inputs)
    }

    /// Evaluate if the provided password satisfies the provided policy
    pub fn satisfies_policy(
        &self,
        password: String,
        strength: u8,
        policy: MasterPasswordPolicyOptions,
    ) -> bool {
        self.0.auth().satisfies_policy(password, strength, &policy)
    }

    /// Hash the user password
    pub async fn hash_password(
        &self,
        email: String,
        password: String,
        kdf_params: Kdf,
        purpose: HashPurpose,
    ) -> Result<B64> {
        Ok(self
            .0
            .kdf()
            .hash_password(email, password, kdf_params, purpose)
            .await?)
    }

    /// Generate keys needed for registration process
    pub fn make_register_keys(
        &self,
        email: String,
        password: String,
        kdf: Kdf,
    ) -> Result<RegisterKeyResponse> {
        Ok(self.0.auth().make_register_keys(email, password, kdf)?)
    }

    /// Generate keys needed for TDE process
    pub async fn make_register_tde_keys(
        &self,
        email: String,
        org_public_key: B64,
        remember_device: bool,
    ) -> Result<RegisterTdeKeyResponse> {
        Ok(self
            .0
            .auth()
            .make_register_tde_keys(email, org_public_key, remember_device)
            .await?)
    }

    /// Generate keys needed to onboard a new user without master key to key connector
    pub fn make_key_connector_keys(&self) -> Result<KeyConnectorResponse> {
        Ok(self.0.auth().make_key_connector_keys()?)
    }

    /// Validate the user password
    ///
    /// To retrieve the user's password hash, use [`AuthClient::hash_password`] with
    /// `HashPurpose::LocalAuthentication` during login and persist it. If the login method has no
    /// password, use the email OTP.
    pub async fn validate_password(&self, password: String, password_hash: B64) -> Result<bool> {
        Ok(self
            .0
            .auth()
            .validate_password(password, password_hash)
            .await?)
    }

    /// Validate the user password without knowing the password hash
    ///
    /// Used for accounts that we know have master passwords but that have not logged in with a
    /// password. Some example are login with device or TDE.
    ///
    /// This works by comparing the provided password against the encrypted user key.
    pub async fn validate_password_user_key(
        &self,
        password: String,
        encrypted_user_key: String,
    ) -> Result<B64> {
        Ok(self
            .0
            .auth()
            .validate_password_user_key(password, encrypted_user_key)
            .await?)
    }

    /// Validate the user PIN
    ///
    /// To validate the user PIN, you need to have the user's pin_protected_user_key. This key is
    /// obtained when enabling PIN unlock on the account with the `derive_pin_key` method.
    ///
    /// This works by comparing the decrypted user key with the current user key, so the client must
    /// be unlocked.
    pub async fn validate_pin(
        &self,
        pin: String,
        pin_protected_user_key: EncString,
    ) -> Result<bool> {
        Ok(self
            .0
            .auth()
            .validate_pin(pin, pin_protected_user_key)
            .await?)
    }

    /// Validates a PIN against a PIN-protected user key envelope.
    ///
    /// The `pin_protected_user_key_envelope` key is obtained when enabling PIN unlock on the
    /// account with the [bitwarden_core::key_management::CryptoClient::enroll_pin] method.
    ///
    /// Returns `false` if validation fails for any reason:
    /// - The PIN is incorrect
    /// - The envelope is corrupted or malformed
    pub fn validate_pin_protected_user_key_envelope(
        &self,
        pin: String,
        pin_protected_user_key_envelope: PasswordProtectedKeyEnvelope,
    ) -> bool {
        self.0
            .auth()
            .validate_pin_protected_user_key_envelope(pin, pin_protected_user_key_envelope)
    }

    /// Generates an auth request key pair and access code, posts the request, and returns it with
    /// its fingerprint.
    pub async fn new_auth_request(
        &self,
        email: String,
        device_identifier: String,
        request_type: AuthRequestType,
    ) -> Result<AuthRequestResponse> {
        Ok(self
            .0
            .auth()
            .new_auth_request(&email, device_identifier, request_type)
            .await?)
    }

    /// Fetches the auth request and returns the fingerprint of its public key for `email`, the
    /// signed-in user's email.
    pub async fn auth_request_fingerprint(
        &self,
        auth_request_id: AuthRequestId,
        email: String,
    ) -> Result<AuthRequestFingerprint> {
        Ok(self
            .0
            .auth()
            .auth_request_fingerprint(auth_request_id, &email)
            .await?)
    }

    /// Fetches the auth request, checks its public key against the confirmed `fingerprint` for
    /// `email`, and encapsulates the user key to it.
    pub async fn approve_auth_request(
        &self,
        fingerprint: AuthRequestFingerprint,
        email: String,
    ) -> Result<UnsignedSharedKey> {
        Ok(self
            .0
            .auth()
            .approve_auth_request(fingerprint, &email)
            .await?)
    }

    /// Trust the current device
    pub fn trust_device(&self) -> Result<TrustDeviceResponse> {
        Ok(self.0.auth().trust_device()?)
    }
}
