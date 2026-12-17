use bitwarden_exporters::ExportError;
use bitwarden_generators::{PassphraseError, PasswordError, PasswordRulesError, UsernameError};

pub type Result<T, E = BitwardenError> = std::result::Result<T, E>;
pub type Error = BitwardenError;

/// The single error type the UniFFI surface returns.
///
/// Every exported function in this crate must return it, through the crate's `Result<T>` alias.
/// See [`bitwarden_uniffi_error`] for why.
// Name is converted from *Error to *Exception, so we can't just name the enum Error because
// Exception already exists
#[derive(uniffi::Error, thiserror::Error, Debug)]
pub enum BitwardenError {
    #[error(transparent)]
    Api(#[from] bitwarden_core::ApiError),
    #[error(transparent)]
    DeriveKeyConnector(#[from] bitwarden_core::key_management::crypto::DeriveKeyConnectorError),
    #[error(transparent)]
    EncryptionSettings(
        #[from] bitwarden_core::client::encryption_settings::EncryptionSettingsError,
    ),
    #[error(transparent)]
    EnrollAdminPasswordReset(
        #[from] bitwarden_core::key_management::crypto::EnrollAdminPasswordResetError,
    ),
    #[error(transparent)]
    MobileCrypto(#[from] bitwarden_core::key_management::crypto::CryptoClientError),
    #[error(transparent)]
    ReinitUserCrypto(#[from] bitwarden_core::key_management::crypto::ReinitUserCryptoError),
    #[error(transparent)]
    ValidateClientSettings(#[from] bitwarden_core::ValidateClientSettingsError),
    #[error(transparent)]
    AuthValidate(#[from] bitwarden_core::auth::AuthValidateError),
    #[error(transparent)]
    ApproveAuthRequest(#[from] bitwarden_core::auth::ApproveAuthRequestError),
    #[error(transparent)]
    TrustDevice(#[from] bitwarden_core::auth::auth_client::TrustDeviceError),
    #[error(transparent)]
    Registration(#[from] bitwarden_auth::registration::RegistrationError),
    #[error(transparent)]
    PasswordPrelogin(#[from] bitwarden_auth::login::login_via_password::PasswordPreloginError),
    #[error(transparent)]
    PasswordLogin(#[from] bitwarden_auth::login::login_via_password::PasswordLoginError),

    #[error(transparent)]
    Fingerprint(#[from] bitwarden_core::platform::FingerprintError),
    #[error(transparent)]
    UserFingerprint(#[from] bitwarden_core::platform::UserFingerprintError),

    #[error(transparent)]
    Crypto(#[from] bitwarden_crypto::CryptoError),

    #[error(transparent)]
    StateRegistry(#[from] bitwarden_state::registry::StateRegistryError),

    // Generators
    #[error(transparent)]
    Username(#[from] UsernameError),
    #[error(transparent)]
    Passphrase(#[from] PassphraseError),
    #[error(transparent)]
    Password(#[from] PasswordError),
    #[error(transparent)]
    PasswordRules(#[from] PasswordRulesError),

    // Vault
    #[error(transparent)]
    Cipher(#[from] bitwarden_vault::CipherError),
    #[error(transparent)]
    Totp(#[from] bitwarden_vault::TotpError),
    #[error(transparent)]
    UriMatcher(#[from] bitwarden_vault::UriMatcherError),
    #[error(transparent)]
    Decrypt(#[from] bitwarden_vault::DecryptError),
    #[error(transparent)]
    DecryptFile(#[from] bitwarden_vault::DecryptFileError),
    #[error(transparent)]
    Encrypt(#[from] bitwarden_vault::EncryptError),
    #[error(transparent)]
    EncryptFile(#[from] bitwarden_vault::EncryptFileError),
    #[error(transparent)]
    CreateCipher(#[from] bitwarden_vault::CreateCipherError),
    #[error(transparent)]
    EditCipher(#[from] bitwarden_vault::EditCipherError),
    #[error(transparent)]
    DeleteCipher(#[from] bitwarden_vault::DeleteCipherError),
    #[error(transparent)]
    GetCipher(#[from] bitwarden_vault::GetCipherError),
    #[error(transparent)]
    RestoreCipher(#[from] bitwarden_vault::RestoreCipherError),
    #[error(transparent)]
    MoveCipher(#[from] bitwarden_vault::MoveCipherError),
    #[error(transparent)]
    BulkUpdateCollectionsCipher(#[from] bitwarden_vault::BulkUpdateCollectionsCipherError),
    #[error(transparent)]
    CreateFolder(#[from] bitwarden_vault::CreateFolderError),
    #[error(transparent)]
    EditFolder(#[from] bitwarden_vault::EditFolderError),
    #[error(transparent)]
    GetFolder(#[from] bitwarden_vault::GetFolderError),
    #[error(transparent)]
    CreateAttachment(#[from] bitwarden_vault::CipherCreateAttachmentError),
    #[error(transparent)]
    DeleteAttachment(#[from] bitwarden_vault::CipherDeleteAttachmentError),
    #[error(transparent)]
    RenewFileUploadUrl(#[from] bitwarden_vault::CipherRenewFileUploadUrlError),
    #[error(transparent)]
    UpgradeAttachment(#[from] bitwarden_vault::CipherUpgradeAttachmentError),
    #[error(transparent)]
    GetAttachmentDownloadUrl(#[from] bitwarden_vault::CipherGetAttachmentDownloadUrlError),

    // Collections
    #[error(transparent)]
    CollectionDecrypt(#[from] bitwarden_collections::error::CollectionDecryptError),
    #[error(transparent)]
    CollectionEncrypt(#[from] bitwarden_collections::error::CollectionEncryptError),

    // Send
    #[error(transparent)]
    SendDecrypt(#[from] bitwarden_send::SendDecryptError),
    #[error(transparent)]
    SendDecryptFile(#[from] bitwarden_send::SendDecryptFileError),
    #[error(transparent)]
    SendEncrypt(#[from] bitwarden_send::SendEncryptError),
    #[error(transparent)]
    SendEncryptFile(#[from] bitwarden_send::SendEncryptFileError),

    #[error(transparent)]
    Export(#[from] ExportError),
    #[error(transparent)]
    Import(#[from] bitwarden_importers::ImportError),

    // Fido
    #[error(transparent)]
    MakeCredential(#[from] bitwarden_fido::MakeCredentialError),
    #[error(transparent)]
    GetAssertion(#[from] bitwarden_fido::GetAssertionError),
    #[error(transparent)]
    SilentlyDiscoverCredentials(#[from] bitwarden_fido::SilentlyDiscoverCredentialsError),
    #[error(transparent)]
    CredentialsForAutofill(#[from] bitwarden_fido::CredentialsForAutofillError),
    #[error(transparent)]
    GetFido2AutofillCredentials(#[from] bitwarden_fido::GetFido2AutofillCredentialsError),
    #[error(transparent)]
    Fido2Client(#[from] bitwarden_fido::Fido2ClientError),
    #[error(transparent)]
    DeviceAuthKey(#[from] bitwarden_fido::DeviceAuthKeyError),

    #[error(transparent)]
    SshGeneration(#[from] bitwarden_ssh::error::KeyGenerationError),
    #[error(transparent)]
    SshImport(#[from] bitwarden_ssh::error::SshKeyImportError),

    #[error(transparent)]
    AcquireCookie(#[from] bitwarden_server_communication_config::AcquireCookieError),

    #[error("Callback invocation failed")]
    Callback,

    #[error("A conversion error occurred: {0}")]
    Conversion(String),
}

impl From<bitwarden_vault::DecryptListError> for BitwardenError {
    fn from(error: bitwarden_vault::DecryptListError) -> Self {
        match error {
            bitwarden_vault::DecryptListError::Crypto(error) => {
                bitwarden_vault::DecryptError::Crypto(error).into()
            }
            // `InvalidInput` only comes from items converted from JavaScript, so a `Vec` from
            // UniFFI never reaches this arm. It exists because the WASM binding shares the error
            // type.
            bitwarden_vault::DecryptListError::InvalidInput(error) => {
                Self::Conversion(error.to_string())
            }
        }
    }
}

/// Required From implementation for UNIFFI callback error handling
/// Converts unexpected mobile exceptions into BitwardenError
impl From<uniffi::UnexpectedUniFFICallbackError> for BitwardenError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Callback
    }
}
