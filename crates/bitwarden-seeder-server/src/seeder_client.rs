use bitwarden_core::{Client, ClientSettings};
use bitwarden_crypto::CipherSuite;

/// The `.invalid` top-level domain never resolves (RFC 2606), so an SDK function that calls the
/// server fails instead of reaching a real one.
const OFFLINE_URL: &str = "https://seeder.invalid";

/// The SDK client of one seeded user.
#[derive(uniffi::Object)]
pub struct SeederClient(pub Client);

#[uniffi::export]
impl SeederClient {
    /// Creates an offline client that uses the cipher suite of the Bitwarden cloud.
    #[uniffi::constructor]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let client = Client::new(Some(ClientSettings {
            identity_url: OFFLINE_URL.to_string(),
            api_url: OFFLINE_URL.to_string(),
            ..Default::default()
        }));

        // The SDK selects the suite from the API URL, and an unknown host gets the FIPS suite.
        client
            .internal
            .get_key_store()
            .set_cipher_suite(CipherSuite::Standard);

        Self(client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_client_uses_standard_cipher_suite() {
        let client = SeederClient::new();

        let cipher_suite = client.0.internal.get_key_store().context().cipher_suite();

        assert_eq!(cipher_suite, CipherSuite::Standard);
    }
}
