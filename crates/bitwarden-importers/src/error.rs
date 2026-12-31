use bitwarden_error::bitwarden_error;
use thiserror::Error;

#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Error, Debug)]
pub enum ImportError {
    #[error("The file is not a valid KeePass database (.kdbx)")]
    KdbxInvalidFormat,
    #[error("The KeePass database exceeds the maximum supported size")]
    KdbxFileTooLarge,
    #[error("Incorrect KeePass password or key file")]
    KdbxWrongCredentials,
    #[error("The KeePass database could not be read; it may be corrupted or unsupported")]
    KdbxCorruptOrUnsupported,

    #[error("The import file is not a valid CSV file")]
    InvalidCsv,
    #[error("The import file is not a valid XML file")]
    InvalidXml,
    #[error(
        "The XML file contains an entity declaration or external DTD reference, which is not allowed"
    )]
    UnsafeXml,
    #[error("The import file exceeds the maximum supported size")]
    ImportFileTooLarge,

    #[error("The 1Password email address is not valid")]
    OnePasswordInvalidEmail,
    #[error("The 1Password sign-in address is not valid")]
    OnePasswordInvalidSignInAddress,
    #[error("The 1Password Secret Key is not valid")]
    OnePasswordInvalidSecretKey,
    #[error("Incorrect 1Password email, password, or Secret Key")]
    OnePasswordBadCredentials,
    #[error("The 1Password account requires a two-factor code")]
    OnePasswordTwoFactorRequired,
    #[error("The 1Password two-factor code was rejected or not entered")]
    OnePasswordTwoFactorFailed,
    #[error("The 1Password sign-in was canceled")]
    OnePasswordCanceled,
    #[error("The new 1Password device was denied on another device")]
    OnePasswordDenied,
    #[error("The 1Password verification code was wrong too many times")]
    OnePasswordVerificationCodeFailed,
    #[error("This 1Password account uses a sign-in method the importer does not support: {0}")]
    OnePasswordUnsupported(String),
    #[error("Could not reach 1Password: {0}")]
    OnePasswordNetwork(String),
    #[error("The 1Password import failed: {0}")]
    OnePasswordInternal(String),
    #[error("The data 1Password returned could not be read")]
    OnePasswordDecryption,

    #[error(transparent)]
    NotAuthenticated(#[from] bitwarden_core::NotAuthenticatedError),
    #[error(transparent)]
    Api(#[from] bitwarden_core::ApiError),
    #[error(transparent)]
    BitwardenCrypto(#[from] bitwarden_crypto::CryptoError),
    /// A Keeper importer cryptography operation failed.
    #[error(transparent)]
    KeeperCrypto(#[from] crate::keeper::crypto::KeeperCryptoError),
    /// Encryption from the shared import bridge (`bitwarden_exporters::encrypt_import`).
    #[error(transparent)]
    Export(#[from] bitwarden_exporters::ExportError),
}
