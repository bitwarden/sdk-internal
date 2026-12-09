use bitwarden_core::auth::AuthRequestResponse;
use bitwarden_crypto::CryptoError;

use crate::login::LoginClient;

#[bitwarden_ffi::wasm_export]
impl LoginClient {
    /// Generates the key pair, fingerprint phrase and access code for a new auth request.
    ///
    /// The caller posts the public key to the server and keeps the private key to open the user
    /// key an approver shares back.
    pub fn new_auth_request(&self, email: String) -> Result<AuthRequestResponse, CryptoError> {
        self.client.auth().new_auth_request(&email)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::Client;
    use bitwarden_crypto::SpkiPublicKeyBytes;

    use super::*;

    #[test]
    fn new_auth_request_returns_a_fingerprint_for_its_own_public_key() {
        let login = LoginClient::new(Client::new(None));

        let request = login
            .new_auth_request("test@bitwarden.com".to_string())
            .unwrap();

        let expected = bitwarden_crypto::fingerprint(
            "test@bitwarden.com",
            &SpkiPublicKeyBytes::from(&request.public_key),
        )
        .unwrap();
        assert_eq!(request.fingerprint, expected);
        assert_eq!(request.access_code.len(), 25);
    }
}
