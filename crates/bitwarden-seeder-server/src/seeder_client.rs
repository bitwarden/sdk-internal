use bitwarden_core::Client;

/// The SDK client of one seeded user.
#[derive(uniffi::Object)]
pub struct SeederClient(pub Client);

#[uniffi::export]
impl SeederClient {
    /// Creates a client with the default settings of the SDK.
    #[uniffi::constructor]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Client::new(None))
    }
}
